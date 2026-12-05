"use client";

import { Activity, Bot, Inbox, LogOut, Pause, Play, RefreshCw, ShieldAlert, Terminal, Timer } from "lucide-react";
import { motion } from "framer-motion";
import type { AuthSessionInfo, ModuleHealth } from "@/types/security";

export type ActiveTab = "agent" | "feed" | "approvals" | "timeline" | "evaluation";

interface HeaderBarProps {
  activeTab: ActiveTab;
  onSelectTab: (tab: ActiveTab) => void;
  pendingApprovals: number;
  modules: ModuleHealth[];
  livePolling: boolean;
  onTogglePolling: () => void;
  onManualRefresh: () => void;
  isLoading: boolean;
  lastSyncedUtc: string | null;
  authSession: AuthSessionInfo;
  onLogout: () => void;
}

export function HeaderBar({
  activeTab,
  onSelectTab,
  pendingApprovals,
  modules,
  livePolling,
  onTogglePolling,
  onManualRefresh,
  isLoading,
  lastSyncedUtc,
  authSession,
  onLogout,
}: HeaderBarProps) {
  const tabs: { id: ActiveTab; label: string; icon: React.ReactNode; badge?: number }[] = [
    { id: "agent", label: "Agent Console", icon: <Bot className="h-4 w-4" /> },
    { id: "feed", label: "Security Feed", icon: <Activity className="h-4 w-4" /> },
    {
      id: "approvals",
      label: "Approval Inbox",
      icon: <Inbox className="h-4 w-4" />,
      badge: pendingApprovals,
    },
    { id: "timeline", label: "Audit Timeline", icon: <Timer className="h-4 w-4" /> },
    { id: "evaluation", label: "8 Attack Scenarios", icon: <Terminal className="h-4 w-4" /> },
  ];

  return (
    <header className="dashboard-header border-b border-[#17191C] bg-[#929DA7]">
      <div className="mx-auto max-w-[1440px] px-4 py-3 sm:px-6">
        {/* Top Row: Identity + Module Health + Live Controls */}
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex items-center gap-3">
            <motion.div whileHover={{ rotate: [-4, 4, 0], scale: 1.06 }} transition={{ duration: 0.3 }} className="flex h-11 w-11 items-center justify-center border-2 border-[#17191C] bg-[#D4AF7C] text-black shadow-[2px_2px_0px_#000000]">
              <ShieldAlert className="h-6 w-6" />
            </motion.div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-lg font-bold tracking-tight text-black sm:text-xl">
                  LIVE SECURITY GUARD
                </h1>
                <span className="border border-[#17191C] bg-[#FF4B32] px-1.5 py-0.5 text-[10px] font-bold uppercase tracking-widest text-black font-mono-tech">
                  M4 CONSOLE
                </span>
              </div>
              <p className="text-xs font-medium text-black">
                Pre-Execution AI Tool Gateway &bull; Audit Trail, Approval Authority &amp; Evaluation
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {/* Module Health Strip */}
            <div className="flex flex-wrap items-center gap-1.5 border border-[#17191C] bg-[#84909B] px-2.5 py-1">
              {modules.map((mod) => (
                <span
                  key={mod.module_id}
                  title={`${mod.name} (${mod.owner}) — ${mod.details}`}
                  className="inline-flex items-center gap-1 border border-[#17191C]/40 bg-[#9BA6B0] px-1.5 py-0.5 text-[10px] font-bold text-black font-mono-tech"
                >
                  <span
                    className={`h-2 w-2 rounded-full ${
                      mod.status === "HEALTHY" ? "bg-[#17191C]" : "bg-[#FF4B32]"
                    }`}
                  />
                  {mod.module_id}:{mod.status === "HEALTHY" ? "LIVE" : "MOCK"}
                </span>
              ))}
            </div>

            <button
              type="button"
              onClick={onTogglePolling}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-mono-tech ${
                livePolling ? "btn-coral" : "btn-ghost-steel"
              }`}
              title="Toggle 5-second live polling"
            >
              {livePolling ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
              {livePolling ? "LIVE 5s" : "PAUSED"}
            </button>

            <button
              type="button"
              onClick={onManualRefresh}
              disabled={isLoading}
              className="btn-midnight inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-mono-tech disabled:opacity-60"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${isLoading ? "animate-spin" : ""}`} />
              SYNC
            </button>

            <span className="border border-[#17191C] bg-[#D9CBB0] px-2.5 py-1.5 text-[11px] font-bold text-black font-mono-tech">
              {authSession.principal} ({authSession.role} &bull; {authSession.tenant_id})
            </span>

            <button
              type="button"
              onClick={onLogout}
              className="btn-ghost-steel inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-mono-tech"
              title="Revoke session token and sign out"
            >
              <LogOut className="h-3.5 w-3.5" />
              LOGOUT
            </button>
          </div>
        </div>

        {/* Bottom Row: Navigation Tabs + UTC Sync Timestamp */}
        <div className="mt-3 flex flex-col gap-2 border-t border-[#17191C]/25 pt-3 sm:flex-row sm:items-center sm:justify-between">
          <nav className="flex flex-wrap gap-2" aria-label="Dashboard sections">
            {tabs.map((tab) => {
              const active = activeTab === tab.id;
              return (
                <motion.button
                  key={tab.id}
                  type="button"
                  onClick={() => onSelectTab(tab.id)}
                  whileHover={{ y: -2 }}
                  whileTap={{ scale: 0.97 }}
                  transition={{ type: "spring", stiffness: 420, damping: 24 }}
                  className={`inline-flex items-center gap-2 px-3.5 py-2 text-xs font-bold uppercase tracking-wider transition-all ${
                    active
                      ? "bg-[#FF4B32] text-black border-[1.5px] border-[#17191C] shadow-[2px_2px_0px_#17191C]"
                      : "bg-[#9BA6B0] text-black border-[1.5px] border-[#17191C]/40 hover:border-[#17191C] hover:bg-[#A6B0B9]"
                  }`}
                >
                  {tab.icon}
                  <span>{tab.label}</span>
                  {typeof tab.badge === "number" && tab.badge > 0 && (
                    <motion.span
                      className={`ml-0.5 px-1.5 py-0.5 text-[10px] font-bold font-mono-tech ${
                        active ? "bg-[#D9CBB0] text-black border border-[#17191C]" : "bg-[#FF4B32] text-black border border-[#17191C]"
                      }`}
                      initial={{ scale: 0.7 }}
                      animate={{ scale: 1 }}
                    >
                      {tab.badge}
                    </motion.span>
                  )}
                </motion.button>
              );
            })}
          </nav>

          <div className="text-[11px] font-medium text-black font-mono-tech">
            {lastSyncedUtc ? `LAST SYNC: ${lastSyncedUtc}` : "INITIALIZING TELEMETRY..."}
          </div>
        </div>
      </div>
    </header>
  );
}
