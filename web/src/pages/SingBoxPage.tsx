import { Box, FileCode, ScrollText } from "lucide-react";
import { AppShell } from "@/components/AppShell";
import { DualCoreSwitchCard } from "@/components/proxy/DualCoreSwitchCard";
import { SingBoxConfigPanel } from "@/components/proxy/SingBoxConfigPanel";
import { useApiPath } from "@/lib/use-api";

export function SingBoxPage({ tab }: { tab: "overview" | "config" | "logs" }) {
  const status = useApiPath<any>("/api/v1/singbox/status", [], 5000);
  const logs = useApiPath<any>(tab === "logs" ? "/api/v1/singbox/logs?lines=200" : "", [], 5000);
  const data = status.data?.data || {};
  const isRunning = Boolean(data.running || String(data.status).toLowerCase() === "running");

  return (
    <AppShell>
      <div className="space-y-5 animate-fade-in">
        <div className="flex items-center gap-3">
          <div className="rounded-xl bg-primary/10 p-2 text-primary">
            <Box className="h-6 w-6" />
          </div>
          <div>
            <h1 className="text-2xl font-bold">Sing-Box (reF1nd)</h1>
            <p className="text-sm text-muted-foreground">
              {data.version || (data.installed ? "已安装" : "未安装")} · {isRunning ? "运行中" : "待命/已停止"} · {data.config_mode === "custom" ? "独立自定义 JSON" : "自动编译跟随 Mihomo"}
            </p>
          </div>
        </div>

        <DualCoreSwitchCard onSwitched={() => void status.reload()} />

        {tab === "config" && (
          <section className="space-y-3">
            <div className="flex items-center gap-2 font-semibold">
              <FileCode className="h-5 w-5 text-primary" />
              Sing-Box (JSON) 配置管理
            </div>
            <SingBoxConfigPanel />
          </section>
        )}

        {tab === "logs" && (
          <section className="rounded-xl border bg-card p-5">
            <div className="mb-4 flex items-center gap-2 font-semibold">
              <ScrollText className="h-5 w-5 text-primary" />
              Sing-Box 日志
            </div>
            <pre className="max-h-96 overflow-auto rounded-lg border bg-muted/40 p-4 font-mono text-xs leading-5 text-foreground">
              {logs.data?.data?.content || "暂无日志"}
            </pre>
          </section>
        )}
      </div>
    </AppShell>
  );
}
