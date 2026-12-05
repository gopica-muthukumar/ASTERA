"use client";

import { AlertTriangle, Eye, Search, ShieldOff } from "lucide-react";
import type { AuditEventRecord, DecisionType, SeverityLevel } from "@/types/security";
import { DecisionBadge, IncidentStatusBadge, SeverityBadge, formatUtcTime } from "./Badges";

interface SecurityFeedProps {
  events: AuditEventRecord[];
  selectedEventId: string | null;
  onSelectEvent: (event: AuditEventRecord) => void;
  onCorrelateSession: (sessionId: string) => void;
  decisionFilter: string;
  onDecisionFilterChange: (value: string) => void;
  severityFilter: string;
  onSeverityFilterChange: (value: string) => void;
  searchQuery: string;
  onSearchQueryChange: (value: string) => void;
}

const DECISIONS: Array<"ALL" | DecisionType> = [
  "ALL",
  "DENY_WITH_DECOY",
  "DENY",
  "REQUIRE_APPROVAL",
  "ALLOW",
];

const SEVERITIES: Array<"ALL" | SeverityLevel> = ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"];

export function SecurityFeed({
  events,
  selectedEventId,
  onSelectEvent,
  onCorrelateSession,
  decisionFilter,
  onDecisionFilterChange,
  severityFilter,
  onSeverityFilterChange,
  searchQuery,
  onSearchQueryChange,
}: SecurityFeedProps) {
  return (
    <div className="panel-steel flex flex-col overflow-hidden">
      {/* Filter Toolbar */}
      <div className="border-b-2 border-[#17191C] bg-[#84909B] p-3.5">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <div className="relative flex-1">
            <Search className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-black" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => onSearchQueryChange(e.target.value)}
              placeholder="Filter by request_id, session, task, tool, resource, or policy reason..."
              className="w-full border-[1.5px] border-[#17191C] bg-[#9BA6B0] py-2 pr-3 pl-9 text-xs font-medium text-black placeholder:text-black/65 focus:border-[#FF4B32] focus:outline-none"
            />
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            {DECISIONS.map((dec) => {
              const active = decisionFilter === dec;
              return (
                <button
                  key={dec}
                  type="button"
                  onClick={() => onDecisionFilterChange(dec)}
                  className={`border px-2.5 py-1 text-[11px] font-bold uppercase tracking-wider font-mono-tech transition-colors ${
                    active
                      ? "border-[#17191C] bg-[#FF4B32] text-black"
                      : "border-[#17191C]/50 bg-[#9BA6B0] text-black hover:border-[#17191C]"
                  }`}
                >
                  {dec}
                </button>
              );
            })}

            <select
              value={severityFilter}
              onChange={(e) => onSeverityFilterChange(e.target.value)}
              aria-label="Filter by severity"
              className="border-[1.5px] border-[#17191C] bg-[#9BA6B0] px-2.5 py-1 text-[11px] font-bold uppercase text-black font-mono-tech focus:border-[#FF4B32] focus:outline-none"
            >
              {SEVERITIES.map((sev) => (
                <option key={sev} value={sev}>
                  SEV: {sev}
                </option>
              ))}
            </select>
          </div>
        </div>
      </div>

      {/* Event List */}
      <div className="max-h-[640px] divide-y divide-[#17191C]/25 overflow-y-auto">
        {events.length === 0 ? (
          <div className="empty-state flex flex-col items-center justify-center gap-3 p-10 text-center">
            <span className="empty-state-icon"><ShieldOff className="h-6 w-6" /></span>
            <p className="text-sm font-bold text-black">No matching security events</p>
            <p className="max-w-md text-xs leading-relaxed text-black">
              Adjust filters or trigger one of the 8 simulated attack scenarios.
            </p>
          </div>
        ) : (
          events.map((evt) => {
            const isSelected = evt.event_id === selectedEventId;
            return (
              <div
                key={evt.event_id}
                onClick={() => onSelectEvent(evt)}
                role="button"
                tabIndex={0}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    onSelectEvent(evt);
                  }
                }}
                className={`group cursor-pointer border-l-4 px-4 py-3 transition-colors ${
                  isSelected
                    ? "border-l-[#FF4B32] bg-[#A6B0B9]"
                    : "border-l-transparent hover:border-l-[#17191C] hover:bg-[#A6B0B9]/70"
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <DecisionBadge decision={evt.decision} />
                    <SeverityBadge severity={evt.severity} />
                    <IncidentStatusBadge status={evt.incident_status} />
                    {evt.dtde.decoy_delivered && (
                      <span className="border border-[#17191C] bg-[#FF4B32] px-1.5 py-0.5 text-[10px] font-bold uppercase text-black font-mono-tech">
                        DTDE DECOY
                      </span>
                    )}
                    {evt.atee.suspended && (
                      <span className="inline-flex items-center gap-1 border border-black bg-[#D4AF7C] px-1.5 py-0.5 text-[10px] font-bold uppercase text-black font-mono-tech">
                        <AlertTriangle className="h-3 w-3" /> ATEE SUSPENDED
                      </span>
                    )}
                    {!evt.atee.suspended && evt.atee.strikes > 0 && (
                      <span className="border border-[#17191C] bg-[#84909B] px-1.5 py-0.5 text-[10px] font-bold uppercase text-black font-mono-tech">
                        STRIKES {evt.atee.strikes}/2
                      </span>
                    )}
                  </div>

                  <span className="text-[11px] font-semibold text-black font-mono-tech">
                    {formatUtcTime(evt.timestamp_utc)}
                  </span>
                </div>

                <div className="mt-2 flex flex-col gap-1 sm:flex-row sm:items-center sm:justify-between">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 text-sm font-bold text-black">
                      <span className="border border-[#17191C] bg-[#D9CBB0] px-1.5 py-0.5 text-xs text-black font-mono-tech">
                        {evt.tool}.{evt.operation}
                      </span>
                      <span className="truncate font-mono-tech text-xs">{evt.resource}</span>
                    </div>
                    <p className="mt-1 line-clamp-1 text-xs font-medium text-black">
                      {evt.reason}
                    </p>
                  </div>

                  <div className="flex shrink-0 items-center gap-2 pt-1 sm:pt-0">
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        onCorrelateSession(evt.session_id);
                      }}
                      className="border border-[#17191C]/50 bg-[#929DA7] px-2 py-1 text-[10px] font-bold text-black font-mono-tech hover:border-[#FF4B32] hover:bg-[#FF4B32]"
                      title="View correlated timeline for this session"
                    >
                      {evt.session_id} &rarr;
                    </button>
                    <span className="inline-flex items-center gap-1 text-[11px] font-bold text-black group-hover:text-black">
                      <Eye className="h-3.5 w-3.5" /> Inspect
                    </span>
                  </div>
                </div>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
