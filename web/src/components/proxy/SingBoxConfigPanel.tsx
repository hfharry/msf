"use client";

import { useCallback, useEffect, useState } from "react";
import { CheckCircle2, RefreshCw, RotateCcw, Save, ShieldAlert, TriangleAlert } from "lucide-react";
import { api, apiData } from "@/lib/api";

interface SingBoxReport {
  compiled_outbounds?: number;
  compiled_endpoints?: number;
  compiled_groups?: number;
  compiled_rule_sets?: number;
  skipped_nodes?: Array<{ name: string; type: string; reason: string }>;
  degraded_groups?: string[];
}

export function SingBoxConfigPanel() {
  const [content, setContent] = useState("");
  const [mode, setMode] = useState<"generated" | "custom">("generated");
  const [appliedPath, setAppliedPath] = useState("");
  const [report, setReport] = useState<SingBoxReport | null>(null);
  const [history, setHistory] = useState<Array<{ id: number; file_path: string; created_at: string; change_note?: string }>>([]);
  const [customName, setCustomName] = useState("custom.json");
  const [validation, setValidation] = useState<{ valid?: boolean; error?: string } | null>(null);
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      const [cfgRes, histRes] = await Promise.all([
        api<any>("/api/v1/singbox/config"),
        api<any>("/api/v1/singbox/configs"),
      ]);
      const data = apiData<any>(cfgRes, {});
      setContent(String(data.content || cfgRes?.content || ""));
      setMode(data.mode?.mode === "custom" ? "custom" : "generated");
      setAppliedPath(String(data.mode?.applied || ""));
      setReport(data.compile_report || null);
      setHistory(Array.isArray(histRes?.data) ? histRes.data : []);
    } catch (err) {
      setMessage(err instanceof Error ? err.message : "加载 Sing-Box 配置失败");
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const previewCompile = async () => {
    setBusy(true);
    setMessage("");
    try {
      const res = await api<any>("/api/v1/singbox/compile-preview", { method: "POST", body: JSON.stringify({}) });
      const data = apiData<any>(res, {});
      setContent(String(data.content || ""));
      setReport(data.report || null);
      setMessage("已刷新编译预览（未切换核心）");
    } catch (err) {
      setMessage(err instanceof Error ? err.message : "编译预览失败");
    } finally {
      setBusy(false);
    }
  };

  const validate = async () => {
    setBusy(true);
    setValidation(null);
    try {
      const res = await api<any>("/api/v1/singbox/validate", { method: "POST", body: JSON.stringify({ content }) });
      setValidation({ valid: Boolean(res?.valid), error: res?.error });
    } catch (err) {
      setValidation({ valid: false, error: err instanceof Error ? err.message : "校验失败" });
    } finally {
      setBusy(false);
    }
  };

  const saveAndApplyCustom = async () => {
    setBusy(true);
    setMessage("");
    try {
      const saveRes = await api<any>("/api/v1/singbox/user-configs", {
        method: "POST",
        body: JSON.stringify({ name: customName, content, overwrite: true }),
      });
      const path = saveRes?.data?.path || `configs/singbox/user_configs/${customName}`;
      await api<any>("/api/v1/singbox/user-configs/apply", {
        method: "POST",
        body: JSON.stringify({ path, restart: true }),
      });
      setMessage(`已应用独立自定义配置：${path}`);
      window.dispatchEvent(new CustomEvent("msf:proxy-core-changed"));
      await load();
    } catch (err) {
      setMessage(err instanceof Error ? err.message : "应用自定义 JSON 失败");
    } finally {
      setBusy(false);
    }
  };

  const restoreGenerated = async () => {
    setBusy(true);
    setMessage("");
    try {
      await api<any>("/api/v1/singbox/config/restore-default", { method: "POST" });
      setMessage("已恢复跟随 Mihomo 自动编译");
      window.dispatchEvent(new CustomEvent("msf:proxy-core-changed"));
      await load();
    } catch (err) {
      setMessage(err instanceof Error ? err.message : "恢复自动编译失败");
    } finally {
      setBusy(false);
    }
  };

  const rollback = async (id: number) => {
    setBusy(true);
    try {
      await api<any>(`/api/v1/singbox/config/${id}/rollback`, { method: "POST" });
      setMessage(`已回滚至历史版本 #${id}`);
      await load();
    } catch (err) {
      setMessage(err instanceof Error ? err.message : "回滚失败");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-border/70 bg-card p-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-sm font-semibold">
            <span>配置模式：</span>
            <span className="rounded-full bg-primary/10 px-2.5 py-0.5 text-xs text-primary">
              {mode === "custom" ? `独立自定义 JSON (${appliedPath || "custom"})` : "自动编译跟随 Mihomo"}
            </span>
          </div>
          {report ? (
            <p className="text-xs text-muted-foreground">
              节点 {report.compiled_outbounds ?? 0} · WireGuard 端点 {report.compiled_endpoints ?? 0} · 策略组 {report.compiled_groups ?? 0} · 规则集 {report.compiled_rule_sets ?? 0}
            </p>
          ) : null}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button type="button" disabled={busy} onClick={() => void previewCompile()} className="inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium hover:bg-muted disabled:opacity-50">
            <RefreshCw className="h-3.5 w-3.5" /> 刷新编译预览
          </button>
          <button type="button" disabled={busy} onClick={() => void validate()} className="inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium hover:bg-muted disabled:opacity-50">
            <CheckCircle2 className="h-3.5 w-3.5" /> 校验配置 (sing-box check)
          </button>
          {mode === "custom" ? (
            <button type="button" disabled={busy} onClick={() => void restoreGenerated()} className="inline-flex items-center gap-1.5 rounded-lg bg-secondary px-3 py-1.5 text-xs font-medium hover:bg-secondary/80 disabled:opacity-50">
              <RotateCcw className="h-3.5 w-3.5" /> 恢复跟随 Mihomo 自动编译
            </button>
          ) : null}
        </div>
      </div>

      {validation ? (
        <div className={`flex items-center gap-2 rounded-lg border px-3 py-2 text-xs ${validation.valid ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300" : "border-destructive/30 bg-destructive/10 text-destructive"}`}>
          {validation.valid ? <CheckCircle2 className="h-4 w-4" /> : <TriangleAlert className="h-4 w-4" />}
          <span>{validation.valid ? "sing-box check 校验通过（0 错误）" : `校验失败：${validation.error || "未知错误"}`}</span>
        </div>
      ) : null}

      {message ? <div className="rounded-lg border border-border bg-muted/40 px-3 py-2 text-xs text-foreground">{message}</div> : null}

      {(report?.skipped_nodes?.length || report?.degraded_groups?.length) ? (
        <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-800 dark:text-amber-200">
          <div className="flex items-center gap-1.5 font-medium">
            <ShieldAlert className="h-3.5 w-3.5" />
            兼容性说明：跳过 {report?.skipped_nodes?.length ?? 0} 个节点，降级 {report?.degraded_groups?.length ?? 0} 个策略组
          </div>
        </div>
      ) : null}

      <div className="rounded-xl border border-border/70 bg-card p-4 space-y-3">
        <div className="flex flex-wrap items-center gap-2">
          <input
            type="text"
            value={customName}
            onChange={(e) => setCustomName(e.target.value)}
            placeholder="custom.json"
            className="h-8 rounded-lg border border-input bg-background px-2.5 text-xs"
          />
          <button
            type="button"
            disabled={busy}
            onClick={() => void saveAndApplyCustom()}
            className="inline-flex items-center gap-1.5 rounded-lg bg-primary px-3 py-1.5 text-xs font-medium text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
          >
            <Save className="h-3.5 w-3.5" /> 切换为独立自定义 JSON
          </button>
        </div>
        <textarea
          value={content}
          onChange={(e) => setContent(e.target.value)}
          spellCheck={false}
          className="h-[420px] w-full rounded-lg border border-input bg-muted/30 p-3 font-mono text-xs leading-5"
        />
      </div>

      {history.length > 0 ? (
        <div className="rounded-xl border border-border/70 bg-card p-4">
          <h3 className="mb-2 text-xs font-semibold text-muted-foreground">历史版本</h3>
          <div className="space-y-1.5">
            {history.slice(0, 8).map((h) => (
              <div key={h.id} className="flex items-center justify-between gap-2 rounded-lg border border-border/50 px-3 py-1.5 text-xs">
                <span className="truncate font-mono">{h.file_path} · {h.created_at}</span>
                <button type="button" disabled={busy} onClick={() => void rollback(h.id)} className="shrink-0 rounded border px-2 py-0.5 text-[11px] hover:bg-muted">
                  回滚
                </button>
              </div>
            ))}
          </div>
        </div>
      ) : null}
    </div>
  );
}
