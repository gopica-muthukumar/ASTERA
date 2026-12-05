"use client";

import { useState } from "react";
import { GitCommitHorizontal, Search } from "lucide-react";
import type { AuditEventRecord } from "@/types/security";
import { DecisionBadge, IncidentStatusBadge, SeverityBadge, formatUtcTime } from "./Badges";

interface AuditTimelineProps {
  events: AuditEventRecord[];
  activeSessionId: string;
  onSessionSearch: (sessionId: string) => void;
  timelineEvents: AuditEventRecord[];
}

export function AuditTimeline({
  events,
  activeSessionId,
  onSessionSearch,
  timelineEvents,
}: AuditTimelineProps) {
  const [inputId, setInputId] = useState(activeSessionId);

  const uniqueSessions = Array.from(new Set(events.map((e) => e.session_id)));

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (inputId.trim()) {
      onSessionSearch(inputId.trim());
    }
  };

  return (
    <div className="space-y-4">
      <div className="panel-steel p-4">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <h2 className="text-base font-bold text-black">
              Correlated Audit Timeline &amp; Session Trace
            </h2>
            <p className="text-xs text-black">
              Correlates user request, source content provenance, tool call, policy decision, approval, execution result, ATEE strikes/suspension, DTDE decoy, and recovery.
            </p>
          </div>

          <form onSubmit={handleSubmit} className="flex items-center gap-2">
            <div className="relative">
              <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-black" />
              <input
                type="text"
                value={inputId}
                onChange={(e) => setInputId(e.target.value)}
                placeholder="Enter session_id..."
                className="border-[1.5px] border-[#17191C] bg-[#A6B0B9] py-1.5 pr-3 pl-8 text-xs text-black font-mono-tech focus:border-[#FF4B32] focus:outline-none"
              />
            </div>
            <button type="submit" className="btn-coral px-3 py-1.5 text-xs font-mono-tech">
              TRACE
            </button>
          </form>
        </div>

        {/* Quick Session Pills */}
        <div className="mt-3 flex flex-wrap items-center gap-1.5">
          <span className="text-[10px] font-bold uppercase tracking-wider text-black">
            Active Sessions:
          </span>
          {uniqueSessions.map((sid) => {
            const active = sid === activeSessionId;
            return (
              <button
                key={sid}
                type="button"
                onClick={() => {
                  setInputId(sid);
                  onSessionSearch(sid);
                }}
                className={`border px-2 py-0.5 text-[11px] font-bold font-mono-tech ${
                  active
                    ? "border-[#17191C] bg-[#FF4B32] text-black"
                    : "border-[#17191C]/50 bg-[#9BA6B0] text-black hover:border-[#17191C]"
                }`}
              >
                {sid}
              </button>
            );
          })}
        </div>
      </div>

      {/* Vertical Connected Timeline */}
      <div className="panel-steel p-5">
        {timelineEvents.length === 0 ? (
          <div className="empty-state flex flex-col items-center justify-center gap-3 p-8 text-center">
            <span className="empty-state-icon"><GitCommitHorizontal className="h-6 w-6" /></span>
            <p className="text-sm font-bold text-black">Trace a session lifecycle</p>
            <p className="max-w-md text-xs leading-relaxed text-black">Select an active session above or enter a session ID to reveal its correlated policy, tool, approval, and recovery events.</p>
          </div>
        ) : (
          <div className="relative space-y-4 pl-6 before:absolute before:top-2 before:bottom-2 before:left-2.5 before:w-0.5 before:bg-[#17191C]">
            {timelineEvents.map((evt) => {
              const isAlert =
                evt.decision === "DENY" ||
                evt.decision === "DENY_WITH_DECOY" ||
                evt.atee.suspended;
              return (
                <div key={evt.event_id} className="relative">
                  <span
                    className={`absolute -left-[21px] top-3 flex h-4 w-4 items-center justify-center border-[1.5px] border-[#17191C] ${
                      isAlert ? "bg-[#FF4B32]" : "bg-[#9BA6B0]"
                    }`}
                  >
                    <GitCommitHorizontal className="h-2.5 w-2.5 text-black" />
                  </span>

                  <div className="panel-steel-flat p-3.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="border border-black bg-[#D4AF7C] px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider text-black font-mono-tech">
                          {evt.correlation_stage}
                        </span>
                        <DecisionBadge decision={evt.decision} />
                        <SeverityBadge severity={evt.severity} />
                        <IncidentStatusBadge status={evt.incident_status} />
                      </div>
                      <span className="text-[11px] font-semibold text-black font-mono-tech">
                        {formatUtcTime(evt.timestamp_utc)}
                      </span>
                    </div>

                    <div className="mt-2 grid grid-cols-1 gap-2 text-xs md:grid-cols-3">
                      <div className="md:col-span-2">
                        <div className="font-bold text-black font-mono-tech">
                          {evt.tool}.{evt.operation} &rarr; {evt.resource}
                        </div>
                        <p className="mt-1 text-black">{evt.reason}</p>
                      </div>
                      <div className="panel-recessed space-y-1 p-2 text-[10px] font-mono-tech">
                        <div>REQ: {evt.request_id}</div>
                        <div>TASK: {evt.task_id}</div>
                        <div>RESULT: {evt.result_status}</div>
                        <div>
                          ATEE: {evt.atee.strikes}/2{" "}
                          {evt.atee.suspended ? "(SUSPENDED)" : ""} | DTDE:{" "}
                          {evt.dtde.decoy_delivered ? "DECOY" : "NONE"}
                        </div>
                      </div>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
