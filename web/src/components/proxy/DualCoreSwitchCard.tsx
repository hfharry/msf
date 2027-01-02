"use client";

import { useCallback, useEffect, useState } from "react";
import { ArrowRightLeft, Box, ChevronDown, ChevronUp, Loader2, ShieldAlert, Zap } from "lucide-react";
import { api, apiData } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { cn } from "@/lib/utils";

type CoreName = "mihomo" | "singbox";

interface CoreStatus {
  name?: string;
  display_name?: string;
  installed?: boolean;
  running?: boolean;
  status?: string;
  version?: string;
  config_mode?: "generated" | "custom" | string;
}

interface SkippedNode {
  name: string;
  type: string;
  reason: string;
}

interface CompileReport {
  compiled_outbounds?: number;
  compiled_endpoints?: number;
  compiled_groups?: number;
  compiled_rule_sets?: number;
  skipped_nodes?: SkippedNode[];
  degraded_groups?: string[];
  warnings?: string[];
}

export interface ProxyCoreState {
  active_core: CoreName;
  runtime_desired?: string;
  cores?: {
    mihomo?: CoreStatus;
    singbox?: CoreStatus;
  };
  compile_report?: CompileReport | null;
}

export function DualCoreSwitchCard({ compact = false, onSwitched }: { compact?: boolean; onSwitched?: (core: CoreName) => void }) {
  const { user } = useAuth();
  const isAdmin = user?.role === "admin";
  const [state, setState] = useState<ProxyCoreState | null>(null);
  const [loading, setLoading] = useState(true);
  const [switchingTo, setSwitchingTo] = useState<CoreName | null>(null);
  const [phaseText, setPhaseText] = useState("");
  const [error, setError] = useState("");
  const [showCompat, setShowCompat] = useState(false);

  const load = useCallback(async (): Promise<CoreName> => {
    try {
      const payload = await api<any>("/api/v1/proxy/core");
      const data = apiData<ProxyCoreState>(payload, { active_core: "mihomo" });
      setState(data);
      return data.active_core === "singbox" ? "singbox" : "mihomo";
    } catch (err) {
      setError(err instanceof Error ? err.message : "无法读取双核心状态");
      return state?.active_core === "singbox" ? "singbox" : "mihomo";
    } finally {
      setLoading(false);
    }
  }, [state?.active_core]);

  useEffect(() => {
    void load();
    const handler = () => void load();
    window.addEventListener("msf:proxy-core-changed", handler);
    return () => window.removeEventListener("msf:proxy-core-changed", handler);
  }, [load]);

  const activeCore: CoreName = state?.active_core === "singbox" ? "singbox" : "mihomo";
  const skipped = state?.compile_report?.skipped_nodes ?? [];
  const degraded = state?.compile_report?.degraded_groups ?? [];
  const hasCompatNotices = skipped.length > 0 || degraded.length > 0;

  const switchCore = async (target: CoreName) => {
    if (!isAdmin || switchingTo || target === activeCore) return;
    setSwitchingTo(target);
    setError("");
    setPhaseText("预检配置并按需校验目标核心二进制...");
    window.dispatchEvent(new CustomEvent("msf:proxy-core-switching", { detail: { target } }));
    try {
      const payload = await api<any>("/api/v1/proxy/core/switch", {
        method: "POST",
        body: JSON.stringify({ target }),
      });
      if (payload?.success === false) {
        throw new Error(payload.error || "切换代理核心失败");
      }
      const res = apiData<any>(payload, {});
      setPhaseText(`已无感切换至 ${target === "singbox" ? "Sing-Box (reF1nd)" : "Mihomo"}（耗时 ${res.duration_ms ?? 0}ms）`);
      window.dispatchEvent(new CustomEvent("msf:proxy-core-changed", { detail: { active_core: target } }));
      onSwitched?.(target);
      await load();
    } catch (err) {
      const message = err instanceof Error ? err.message : "切换失败，已保持原核心运行";
      setPhaseText("");
      const latestCore = await load();
      setError(message);
      window.dispatchEvent(new CustomEvent("msf:proxy-core-changed", { detail: { active_core: latestCore } }));
    } finally {
      setSwitchingTo(null);
    }
  };

  const renderCoreTile = (core: CoreName, label: string, Icon: typeof Zap) => {
    const info = state?.cores?.[core];
    const isActive = activeCore === core;
    const isInstalled = info?.installed === true;
    const isRunning = info?.running === true || String(info?.status).toLowerCase() === "running";
    const configModeLabel = info?.config_mode === "custom" ? "独立自定义配置" : core === "singbox" ? "自动编译跟随 Mihomo" : "标准生成/自定义 YAML";
    const badgeText = isActive ? (isRunning ? "运行中（激活）" : "已激活（已停止）") : isInstalled ? "待命（已安装）" : "未安装（切换时自动下载）";

    return (
      <div
        key={core}
        className={cn(
          "rounded-xl border p-4 transition-colors",
          isActive ? "border-primary/50 bg-primary/5" : "border-border/70 bg-card/60"
        )}
      >
        <div className="flex items-start justify-between gap-2">
          <div className="flex items-center gap-2 min-w-0">
            <span className={cn("flex h-8 w-8 shrink-0 items-center justify-center rounded-lg", isActive ? "bg-primary/15 text-primary" : "bg-muted text-muted-foreground")}>
              <Icon className="h-4 w-4" />
            </span>
            <div className="min-w-0">
              <div className="text-sm font-semibold text-foreground truncate">{label}</div>
              <div className="text-xs text-muted-foreground truncate">{info?.version || (isInstalled ? "已安装" : "未安装")}</div>
            </div>
          </div>
          <span
            className={cn(
              "shrink-0 rounded-full px-2 py-0.5 text-[11px] font-medium",
              isActive && isRunning
                ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                : isActive
                  ? "bg-primary/15 text-primary"
                  : isInstalled
                    ? "bg-muted text-muted-foreground"
                    : "bg-amber-500/15 text-amber-700 dark:text-amber-300"
            )}
          >
            {badgeText}
          </span>
        </div>

        <div className="mt-3 flex items-center justify-between gap-2">
          <span className="text-[11px] text-muted-foreground">{configModeLabel}</span>
          {!isActive && (
            <button
              type="button"
              disabled={!isAdmin || Boolean(switchingTo)}
              onClick={() => void switchCore(core)}
              title={!isAdmin ? "仅管理员可切换代理核心" : "四步零泄漏原子热切换（保留选路与规则）"}
              className="inline-flex items-center gap-1.5 rounded-lg bg-primary px-3 py-1.5 text-xs font-medium text-primary-foreground transition hover:bg-primary/90 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {switchingTo === core ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <ArrowRightLeft className="h-3.5 w-3.5" />}
              {!isAdmin ? "管理员权限可切换核心" : switchingTo === core ? "切换中..." : "无感切换至此核心"}
            </button>
          )}
        </div>
      </div>
    );
  };

  return (
    <section className={cn("rounded-xl border border-border/70 bg-card/80", compact ? "p-3.5" : "p-4")}>
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <ArrowRightLeft className="h-4 w-4 text-primary" />
          <h2 className="text-sm font-semibold text-foreground">双核心无感热切换</h2>
          <span className="rounded-full bg-primary/10 px-2 py-0.5 text-[11px] font-medium text-primary">
            当前：{activeCore === "singbox" ? "Sing-Box" : "Mihomo"}
          </span>
        </div>
        {phaseText ? <span className="text-xs text-muted-foreground">{phaseText}</span> : null}
      </div>

      {loading && !state ? (
        <div className="flex items-center gap-2 py-4 text-xs text-muted-foreground">
          <Loader2 className="h-4 w-4 animate-spin" />
          正在读取双核心状态...
        </div>
      ) : (
        <div className="grid gap-3 md:grid-cols-2">
          {renderCoreTile("mihomo", "Mihomo", Zap)}
          {renderCoreTile("singbox", "Sing-Box (reF1nd)", Box)}
        </div>
      )}

      {error ? (
        <div className="mt-3 rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive">
          {error}
        </div>
      ) : null}

      {hasCompatNotices ? (
        <div className="mt-3 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs">
          <button
            type="button"
            onClick={() => setShowCompat((v) => !v)}
            className="flex w-full items-center justify-between gap-2 text-left font-medium text-amber-800 dark:text-amber-200"
          >
            <span className="flex items-center gap-1.5">
              <ShieldAlert className="h-3.5 w-3.5" />
              Sing-Box 编译兼容提示：跳过 {skipped.length} 个不兼容节点，降级 {degraded.length} 个策略组
            </span>
            {showCompat ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
          </button>
          {showCompat ? (
            <ul className="mt-2 space-y-1 text-[11px] text-amber-900/80 dark:text-amber-100/80">
              {skipped.map((item) => (
                <li key={`skip-${item.name}`}>
                  • 跳过节点 <strong>{item.name}</strong>（{item.type}）：{item.reason}
                </li>
              ))}
              {degraded.map((msg, idx) => (
                <li key={`deg-${idx}`}>• 策略组调整：{msg}</li>
              ))}
            </ul>
          ) : null}
        </div>
      ) : null}
    </section>
  );
}
