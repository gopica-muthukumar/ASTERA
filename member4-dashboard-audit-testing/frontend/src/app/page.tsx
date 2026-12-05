"use client";

import { useCallback, useEffect, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { AlertTriangle } from "lucide-react";
import { AgentConsole } from "@/components/AgentConsole";
import { ApprovalInbox } from "@/components/ApprovalInbox";
import { AuditTimeline } from "@/components/AuditTimeline";
import { CursorMotion } from "@/components/CursorMotion";
import { EvaluationPanel } from "@/components/EvaluationPanel";
import { HeaderBar, type ActiveTab } from "@/components/HeaderBar";
import { IncidentDrawer } from "@/components/IncidentDrawer";
import { LoginPanel } from "@/components/LoginPanel";
import { MetricsStrip } from "@/components/MetricsStrip";
import { SecurityFeed } from "@/components/SecurityFeed";
import { getAuthToken, lsgApi, setAuthToken, setOnUnauthorized } from "@/lib/api";
import type {
  ApprovalRequestRecord,
  AuditEventRecord,
  AuthSessionInfo,
  DashboardSummaryMetrics,
  ModuleHealth,
  ScenarioMetadata,
  ScenarioRunResponse,
} from "@/types/security";

export default function DashboardPage() {
  const [authSession, setAuthSession] = useState<AuthSessionInfo | null>(null);
  const [checkingSession, setCheckingSession] = useState(true);

  const [activeTab, setActiveTab] = useState<ActiveTab>("agent");
  const [events, setEvents] = useState<AuditEventRecord[]>([]);
  const [selectedEvent, setSelectedEvent] = useState<AuditEventRecord | null>(null);
  const [approvals, setApprovals] = useState<ApprovalRequestRecord[]>([]);
  const [metrics, setMetrics] = useState<DashboardSummaryMetrics | null>(null);
  const [modules, setModules] = useState<ModuleHealth[]>([]);
  const [scenarios, setScenarios] = useState<ScenarioMetadata[]>([]);

  const [decisionFilter, setDecisionFilter] = useState("ALL");
  const [severityFilter, setSeverityFilter] = useState("ALL");
  const [searchQuery, setSearchQuery] = useState("");

  const [activeSessionId, setActiveSessionId] = useState("sess-alpha-01");
  const [timelineEvents, setTimelineEvents] = useState<AuditEventRecord[]>([]);

  const [livePolling, setLivePolling] = useState(true);
  const [isLoading, setIsLoading] = useState(false);
  const [recovering, setRecovering] = useState(false);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);
  const [lastSyncedUtc, setLastSyncedUtc] = useState<string | null>(null);

  useEffect(() => {
    setOnUnauthorized(() => {
      setAuthSession(null);
      setErrorBanner("Session expired or revoked. Please sign in again.");
    });
    const token = getAuthToken();
    if (!token) {
      setCheckingSession(false);
      return;
    }
    lsgApi
      .me()
      .then((profile) => {
        setAuthSession(profile);
      })
      .catch(() => {
        setAuthToken(null);
        setAuthSession(null);
      })
      .finally(() => setCheckingSession(false));
  }, []);

  const syncAll = useCallback(async () => {
    if (!authSession) return;
    setIsLoading(true);
    try {
      const [healthRes, metricsRes, eventsRes, approvalsRes, scenariosRes] = await Promise.all([
        lsgApi.getHealth(),
        lsgApi.getSummaryMetrics(),
        lsgApi.listAuditEvents({
          decision: decisionFilter,
          severity: severityFilter,
          search: searchQuery,
          limit: 200,
        }),
        lsgApi.listApprovals(),
        lsgApi.listScenarios(),
      ]);

      setModules(healthRes.modules);
      setMetrics(metricsRes);
      setEvents(eventsRes);
      setApprovals(approvalsRes);
      setScenarios(scenariosRes);
      setErrorBanner(null);
      setLastSyncedUtc(new Date().toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC"));

      setSelectedEvent((prev) => {
        if (eventsRes.length === 0) return null;
        if (!prev) return eventsRes[0];
        return eventsRes.find((e) => e.event_id === prev.event_id) ?? eventsRes[0];
      });
    } catch (err) {
      setErrorBanner(
        err instanceof Error
          ? `Backend request failed (${err.message}). Ensure unified FastAPI backend is running on port 8000.`
          : "Backend unreachable."
      );
    } finally {
      setIsLoading(false);
    }
  }, [authSession, decisionFilter, severityFilter, searchQuery]);

  const loadTimeline = useCallback(
    async (sessionId: string) => {
      if (!authSession || !sessionId) return;
      try {
        const trace = await lsgApi.getCorrelatedTimeline({ session_id: sessionId });
        setTimelineEvents(trace);
      } catch {
        setTimelineEvents([]);
      }
    },
    [authSession]
  );

  useEffect(() => {
    if (authSession) {
      syncAll();
    }
  }, [authSession, syncAll]);

  useEffect(() => {
    if (authSession) {
      loadTimeline(activeSessionId);
    }
  }, [authSession, activeSessionId, loadTimeline, events.length]);

  useEffect(() => {
    if (!authSession || !livePolling) return;
    const interval = setInterval(() => {
      syncAll();
    }, 5000);
    return () => clearInterval(interval);
  }, [authSession, livePolling, syncAll]);

  const handleOpenTimeline = (sessionId: string) => {
    setActiveSessionId(sessionId);
    setActiveTab("timeline");
    loadTimeline(sessionId);
  };

  const handleApprovalDecision = async (
    approvalId: string,
    payload: {
      decision: "APPROVE" | "REJECT";
      expected_payload_sha256: string;
      comment?: string;
    }
  ): Promise<string> => {
    const res = await lsgApi.submitApprovalDecision(approvalId, payload);
    await syncAll();
    return res.message;
  };

  const handleRunScenario = async (scenarioId: string): Promise<ScenarioRunResponse> => {
    const res = await lsgApi.runScenario(scenarioId);
    await syncAll();
    return res;
  };

  const handleRecoverSession = async (sessionId: string) => {
    setRecovering(true);
    try {
      await lsgApi.recoverSession(sessionId);
      await syncAll();
      await loadTimeline(sessionId);
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : "Session recovery failed.");
    } finally {
      setRecovering(false);
    }
  };

  const handleLogout = async () => {
    await lsgApi.logout();
    setAuthSession(null);
    setEvents([]);
    setApprovals([]);
    setMetrics(null);
  };

  if (checkingSession) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#929DA7] text-xs font-bold font-mono-tech text-black">
        VERIFYING AUTHENTICATION SESSION...
      </div>
    );
  }

  if (!authSession) {
    return (
      <LoginPanel
        onLoggedIn={(session) => {
          setErrorBanner(null);
          setAuthSession(session);
        }}
      />
    );
  }

  return (
    <div className="dashboard-shell min-h-screen bg-[#929DA7] text-black">
      <CursorMotion />
      <motion.div initial={{ y: -18, opacity: 0 }} animate={{ y: 0, opacity: 1 }} transition={{ duration: 0.55, ease: [0.22, 1, 0.36, 1] }}>
        <HeaderBar
          activeTab={activeTab}
          onSelectTab={setActiveTab}
          pendingApprovals={metrics?.pending_approvals ?? 0}
          modules={modules}
          livePolling={livePolling}
          onTogglePolling={() => setLivePolling((p) => !p)}
          onManualRefresh={syncAll}
          isLoading={isLoading}
          lastSyncedUtc={lastSyncedUtc}
          authSession={authSession}
          onLogout={handleLogout}
        />
      </motion.div>

      <main className="mx-auto max-w-[1440px] space-y-5 px-4 py-6 sm:px-6 lg:py-8">
        <motion.section
          className="dashboard-hero relative overflow-hidden border-2 border-[#17191C] bg-[#9BA6B0] p-5 shadow-[5px_5px_0px_#17191C] sm:p-7 lg:p-8"
          initial={{ opacity: 0, y: 22 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ delay: 0.12, duration: 0.65, ease: [0.22, 1, 0.36, 1] }}
        >
          <div className="hero-grid" aria-hidden="true" />
          <div className="relative z-10 grid items-center gap-8 lg:grid-cols-[1fr_auto]">
            <div className="max-w-3xl">
              <motion.div
                className="mb-4 inline-flex items-center gap-2 border border-[#17191C] bg-[#D4AF7C] px-2.5 py-1 text-[10px] font-bold uppercase tracking-[0.2em] text-black font-mono-tech"
                initial={{ opacity: 0, x: -12 }} animate={{ opacity: 1, x: 0 }} transition={{ delay: 0.3 }}
              >
                <span className={`status-pip ${livePolling ? "is-live" : ""}`} />
                Trust boundary active <span className="text-black">/</span> operator console
              </motion.div>
              <h2 className="max-w-3xl text-4xl font-black leading-[0.98] tracking-[-0.055em] text-black sm:text-5xl lg:text-6xl">
                Observe<span className="text-black">.</span> Contain<span className="text-black">.</span> Verify<span className="text-black">.</span>
              </h2>
              <p className="mt-4 max-w-xl text-sm font-medium leading-relaxed text-black sm:text-base">
                One control surface for AI tool activity, policy decisions, and the evidence trail behind every action.
              </p>
              <div className="mt-6 flex flex-wrap items-center gap-x-5 gap-y-2 text-[10px] font-bold uppercase tracking-widest text-black font-mono-tech">
                <span>01 / Inspect</span><span>02 / Decide</span><span>03 / Audit</span>
              </div>
            </div>

            <div className="hero-orbit relative mx-auto hidden h-44 w-56 lg:block" aria-label="Live gateway telemetry">
              <div className="orbit-ring orbit-ring-outer" />
              <div className="orbit-ring orbit-ring-inner" />
              <motion.div className="orbit-core" animate={{ scale: [1, 1.08, 1], boxShadow: ["0 0 0 0 rgba(255,75,50,0.12)", "0 0 0 18px rgba(255,75,50,0)", "0 0 0 0 rgba(255,75,50,0.12)"] }} transition={{ duration: 2.8, repeat: Infinity, ease: "easeOut" }}>
                <span className="text-[9px] font-bold uppercase tracking-[0.18em] text-black font-mono-tech">Gateway</span>
                <span className="mt-1 text-xl font-black text-black">{livePolling ? "LIVE" : "IDLE"}</span>
              </motion.div>
              <span className="orbit-label orbit-label-top">POLICY ENGINE</span>
              <span className="orbit-label orbit-label-bottom">AUDIT STREAM</span>
              <motion.span className="orbit-node" animate={{ rotate: 360 }} transition={{ duration: 14, repeat: Infinity, ease: "linear" }} />
            </div>
          </div>
          <div className="hero-index absolute right-4 top-4 hidden text-[10px] font-bold tracking-widest text-black font-mono-tech sm:block">LSG / 04.01</div>
        </motion.section>

        {errorBanner && (
          <motion.div initial={{ opacity: 0, y: -8 }} animate={{ opacity: 1, y: 0 }} className="flex items-center gap-2 border-2 border-black bg-[#D4AF7C] px-4 py-3 text-xs font-bold text-black font-mono-tech">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            <span>{errorBanner}</span>
          </motion.div>
        )}

        <motion.div initial="hidden" animate="show" variants={{ hidden: {}, show: { transition: { staggerChildren: 0.07, delayChildren: 0.24 } } }}>
          <MetricsStrip metrics={metrics} onJumpApprovals={() => setActiveTab("approvals")} />
        </motion.div>

        <AnimatePresence mode="wait" initial={false}>
        {activeTab === "agent" && (
          <motion.div key="agent" initial={{ opacity: 0, y: 14 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: -8 }} transition={{ duration: 0.25 }}>
            <AgentConsole
              onAfterRun={syncAll}
              onJumpApprovals={() => setActiveTab("approvals")}
            />
          </motion.div>
        )}

        {activeTab === "feed" && (
          <motion.div key="feed" initial={{ opacity: 0, y: 14 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: -8 }} transition={{ duration: 0.25 }} className="grid grid-cols-1 gap-5 xl:grid-cols-12">
            <div className="xl:col-span-7">
              <SecurityFeed
                events={events}
                selectedEventId={selectedEvent?.event_id ?? null}
                onSelectEvent={setSelectedEvent}
                onCorrelateSession={handleOpenTimeline}
                decisionFilter={decisionFilter}
                onDecisionFilterChange={setDecisionFilter}
                severityFilter={severityFilter}
                onSeverityFilterChange={setSeverityFilter}
                searchQuery={searchQuery}
                onSearchQueryChange={setSearchQuery}
              />
            </div>
            <div className="xl:col-span-5">
              <IncidentDrawer
                event={selectedEvent}
                onOpenTimeline={handleOpenTimeline}
                onOpenApprovals={() => setActiveTab("approvals")}
                onRecoverSession={handleRecoverSession}
                recovering={recovering}
              />
            </div>
          </motion.div>
        )}

        {activeTab === "approvals" && (
          <motion.div key="approvals" initial={{ opacity: 0, y: 14 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: -8 }} transition={{ duration: 0.25 }}>
            <ApprovalInbox
              approvals={approvals}
              authSession={authSession}
              onDecide={handleApprovalDecision}
            />
          </motion.div>
        )}

        {activeTab === "timeline" && (
          <motion.div key="timeline" initial={{ opacity: 0, y: 14 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: -8 }} transition={{ duration: 0.25 }}><AuditTimeline
            events={events}
            activeSessionId={activeSessionId}
            onSessionSearch={(sid) => {
              setActiveSessionId(sid);
              loadTimeline(sid);
            }}
            timelineEvents={timelineEvents}
          /></motion.div>
        )}

        {activeTab === "evaluation" && (
          <motion.div key="evaluation" initial={{ opacity: 0, y: 14 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: -8 }} transition={{ duration: 0.25 }}><EvaluationPanel scenarios={scenarios} onRunScenario={handleRunScenario} /></motion.div>
        )}
        </AnimatePresence>
      </main>
    </div>
  );
}
