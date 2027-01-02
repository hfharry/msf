"use client";

import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { ChevronDown } from "lucide-react";
import { cn } from "@/lib/utils";
import { api, apiData } from "@/lib/api";
import { navItems } from "@/lib/dashboard-data";
import type { NavItem } from "@/types";
import { GlassSurface } from "@/components/liquid-glass/GlassSurface";

const GROUP_STATE_STORAGE_KEY = "msf-sidebar-group-open";

function defaultGroupState() {
  return Object.fromEntries(navItems.filter((item) => item.children?.length).map((item) => [item.href, true]));
}

function readGroupState() {
  const defaults = defaultGroupState();
  if (typeof window === "undefined") return defaults;

  try {
    const raw = window.sessionStorage.getItem(GROUP_STATE_STORAGE_KEY);
    if (!raw) return defaults;

    const parsed = JSON.parse(raw) as Record<string, unknown>;
    return Object.fromEntries(
      Object.entries(defaults).map(([key, fallback]) => [key, typeof parsed[key] === "boolean" ? parsed[key] : fallback])
    );
  } catch {
    return defaults;
  }
}

function writeGroupState(state: Record<string, boolean>) {
  if (typeof window === "undefined") return;
  try {
    window.sessionStorage.setItem(GROUP_STATE_STORAGE_KEY, JSON.stringify(state));
  } catch {
    // Ignore storage failures; the current in-memory state still works.
  }
}

/** A shared navigation row for top-level items and indented child links. */
function NavRow({
  item,
  indent,
  active,
  flex1,
  badge,
}: {
  item: NavItem;
  indent?: boolean;
  active: boolean;
  flex1?: boolean;
  badge?: string;
}) {
  const Icon = item.icon;
  return (
    <Link
      href={item.href}
      className={cn(
        "gary-nav-row group/item gap-3 px-3 py-2.5 focus-visible:outline-none",
        flex1 && "flex-1",
        indent && "ml-4",
        active
          ? "gary-nav-row--active font-medium"
          : "text-muted-foreground"
      )}
    >
      <Icon className={cn("h-5 w-5 flex-shrink-0", active && "text-primary")} />
      <span className="text-sm whitespace-nowrap">{item.label}</span>
      {badge ? (
        <span className="ml-auto rounded-full bg-primary/15 px-1.5 py-0.5 text-[10px] font-semibold leading-none text-primary">
          {badge}
        </span>
      ) : null}
    </Link>
  );
}

function itemMatchesPath(item: NavItem, pathname: string) {
  if (item.href === "/") return pathname === "/";
  if (item.href === "/mihomo" && (pathname.startsWith("/proxy") || pathname.startsWith("/singbox"))) return true;
  if (pathname === item.href || pathname.startsWith(`${item.href}/`)) return true;
  return item.children?.some((child) => pathname === child.href || pathname.startsWith(`${child.href}/`)) ?? false;
}

function NavGroup({
  item,
  pathname,
  open,
  onToggle,
  badge,
}: {
  item: NavItem;
  pathname: string;
  open: boolean;
  onToggle: () => void;
  badge?: string;
}) {
  const hasActiveChild = item.children?.some((child) => itemMatchesPath(child, pathname));
  const parentActive = pathname === item.href || (item.href === "/mihomo" && (pathname.startsWith("/proxy") || pathname.startsWith("/singbox")));
  const active = parentActive || Boolean(hasActiveChild);

  return (
    <div className="gary-nav-group">
      <div className="group relative flex items-center">
        <NavRow item={item} active={active} flex1 badge={badge} />
        <button
          type="button"
          onClick={onToggle}
          className="gary-nav-group__toggle gary-icon-button ml-1 flex h-8 w-8 flex-shrink-0 items-center justify-center rounded-[11px] border-0 bg-transparent text-muted-foreground shadow-none"
          aria-label={open ? "收起" : "展开"}
          aria-expanded={open}
        >
          <ChevronDown className="h-4 w-4" />
        </button>
      </div>
      {item.children && (
        <div className="gary-nav-group__children" data-open={open} aria-hidden={!open} inert={!open}>
          <div className="gary-nav-group__children-inner">
            <div className="mt-1 space-y-1">
              {item.children.map((child) => (
                <div key={child.href} className="group relative">
                  <NavRow item={child} indent active={child.href === pathname} />
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export function Sidebar({ hidden = false }: { hidden?: boolean }) {
  const pathname = usePathname();
  const navRef = useRef<HTMLElement | null>(null);
  const previouslyHiddenRef = useRef(hidden);
  const [groupOpen, setGroupOpen] = useState<Record<string, boolean>>(readGroupState);
  const [activeCoreLabel, setActiveCoreLabel] = useState<string>("Mihomo");

  useEffect(() => {
    let cancelled = false;
    const refreshCore = () => {
      void api<any>("/api/v1/proxy/core")
        .then((payload) => {
          if (cancelled) return;
          const data = apiData<any>(payload, {});
          setActiveCoreLabel(data.active_core === "singbox" ? "Sing-Box" : "Mihomo");
        })
        .catch(() => undefined);
    };
    refreshCore();
    window.addEventListener("msf:proxy-core-changed", refreshCore);
    return () => {
      cancelled = true;
      window.removeEventListener("msf:proxy-core-changed", refreshCore);
    };
  }, []);

  const toggleGroup = (key: string) => {
    setGroupOpen((current) => {
      const next = { ...defaultGroupState(), ...current, [key]: !current[key] };
      writeGroupState(next);
      return next;
    });
  };

  useEffect(() => {
    const nav = navRef.current;
    if (!nav) return;
    const saved = Number(window.sessionStorage.getItem("msf-sidebar-scroll") || 0);
    window.requestAnimationFrame(() => {
      nav.scrollTop = saved;
    });
  }, [pathname]);

  useEffect(() => {
    if (previouslyHiddenRef.current && !hidden) {
      const expanded = defaultGroupState();
      setGroupOpen(expanded);
      writeGroupState(expanded);
    }
    previouslyHiddenRef.current = hidden;
  }, [hidden]);

  return (
    <aside
      id="desktop-sidebar"
      className={cn(
        "gary-sidebar fixed left-3 top-20 z-40 hidden max-h-[calc(100dvh-5.75rem)] md:block",
        hidden && "gary-sidebar--hidden"
      )}
      aria-hidden={hidden}
      inert={hidden}
    >
      <GlassSurface
        material="ultrathin"
        className="gary-sidebar-surface max-h-[calc(100dvh-5.75rem)] w-full"
      >
        <div className="flex max-h-[calc(100dvh-5.75rem)] flex-col">
          <nav
            ref={navRef}
            onScroll={(event) => {
              window.sessionStorage.setItem("msf-sidebar-scroll", String(event.currentTarget.scrollTop));
            }}
            className="scrollbar-thin space-y-1 overflow-x-hidden overflow-y-auto px-3 py-4"
          >
            {navItems.map((item) => {
              const active = itemMatchesPath(item, pathname);
              return item.children ? (
                <NavGroup
                  key={item.href}
                  item={item}
                  pathname={pathname}
                  open={groupOpen[item.href] ?? true}
                  onToggle={() => toggleGroup(item.href)}
                  badge={item.href === "/mihomo" ? activeCoreLabel : undefined}
                />
              ) : (
                <div key={item.href} className="group relative">
                  <NavRow item={item} active={active} />
                </div>
              );
            })}
          </nav>
        </div>
      </GlassSurface>
    </aside>
  );
}
