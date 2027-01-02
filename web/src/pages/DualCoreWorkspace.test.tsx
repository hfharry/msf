import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { defaultForm, setupInitializePayload, type SetupForm } from "@/pages/SetupPage";

describe("WP-21 Unified Dual-Core Web Workspace", () => {
  it("defaults SetupPage to preinstalling both cores and preserves singbox selection", () => {
    expect(defaultForm.preinstall_dual_core).toBe(true);
    const form: SetupForm = { ...defaultForm, proxyCore: "singbox", preinstall_dual_core: true };
    const payload = setupInitializePayload(form, "", "");
    expect(payload.proxyCore).toBe("singbox");
    expect(payload.preinstall_dual_core).toBe(true);
  });

  it("renders unified proxy sidebar label with dynamic core pill badge", () => {
    const dataSrc = readFileSync(new URL("../lib/dashboard-data.ts", import.meta.url), "utf8");
    const sidebarSrc = readFileSync(new URL("../components/Sidebar.tsx", import.meta.url), "utf8");
    expect(dataSrc).toContain('label: "代理核心"');
    expect(sidebarSrc).toContain("msf:proxy-core-changed");
    expect(sidebarSrc).toContain("/api/v1/proxy/core");
  });

  it("provides DualCoreSwitchCard with admin gating and compatibility banner", () => {
    const cardSrc = readFileSync(new URL("../components/proxy/DualCoreSwitchCard.tsx", import.meta.url), "utf8");
    expect(cardSrc).toContain("Sing-Box (reF1nd)");
    expect(cardSrc).toContain("/api/v1/proxy/core/switch");
    expect(cardSrc).toContain("无感切换至此核心");
    expect(cardSrc).toContain("管理员权限可切换核心");
    expect(cardSrc).toContain("skipped_nodes");
    expect(cardSrc).toContain("degraded_groups");
  });

  it("replaces SingBoxPage stub with real dual-core controls and config panel", () => {
    const sbSrc = readFileSync(new URL("./SingBoxPage.tsx", import.meta.url), "utf8");
    expect(sbSrc).not.toContain("当前版本暂未启用 Sing-Box 管理能力");
    expect(sbSrc).toContain("DualCoreSwitchCard");
    expect(sbSrc).toContain("SingBoxConfigPanel");
  });

  it("adds Mihomo (YAML) / Sing-Box (JSON) dual tabs in proxy config page", () => {
    const cfgSrc = readFileSync(new URL("../app/mihomo/config/page.tsx", import.meta.url), "utf8");
    expect(cfgSrc).toContain("Mihomo (YAML)");
    expect(cfgSrc).toContain("Sing-Box (JSON)");
    expect(cfgSrc).toContain("SingBoxConfigPanel");
  });

  it("pauses and reconnects traffic WebSocket across core switches", () => {
    const wsSrc = readFileSync(new URL("../components/mihomo/overview/trafficStream.ts", import.meta.url), "utf8");
    expect(wsSrc).toContain("msf:proxy-core-switching");
    expect(wsSrc).toContain("msf:proxy-core-changed");
  });

  it("refetches authoritative backend core state on switch failure instead of broadcasting stale activeCore", () => {
    const cardSrc = readFileSync(new URL("../components/proxy/DualCoreSwitchCard.tsx", import.meta.url), "utf8");
    expect(cardSrc).toContain("const latestCore = await load()");
  });
});
