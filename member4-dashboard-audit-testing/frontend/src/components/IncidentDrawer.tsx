"use client";

import { AlertOctagon, ArrowRight, FileWarning, Lock, RefreshCcw, ShieldAlert, ShieldCheck } from "lucide-react";
import type { AuditEventRecord } from "@/types/security";
import { DecisionBadge, IncidentStatusBadge, SeverityBadge, formatUtcTime } from "./Badges";

interface IncidentDrawerProps {
  event: AuditEventRecord | null;
  onOpenTimeline: (sessionId: string) => void;
  onOpenApprovals: () => void;
  onRecoverSession: (sessionId: string) => Promise<void>;
  recovering: boolean;
}

export function IncidentDrawer({
  event,
  onOpenTimeline,
  onOpenApprovals,
  onRecoverSession,
  recovering,
}: IncidentDrawerProps) {
  if (!event) {
    return (
      <aside className="panel-steel empty-state flex h-full min-h-[400px] flex-col items-center justify-center gap-2 p-8 text-center">
        <span className="empty-state-icon"><ShieldCheck className="h-6 w-6" /></span>
        <p className="mt-3 text-sm font-bold text-black">Select an Event to Inspect</p>
        <p className="mt-1 max-w-xs text-xs text-black">
          View exact tool operation, target resource, untrusted provenance, policy rationale, safe next step, and redacted arguments.
        </p>
      </aside>
    );
  }

  return (
    <aside className="panel-steel flex flex-col overflow-hidden">
      {/* Header */}
      <div className="border-b-2 border-[#17191C] bg-[#D4AF7C] px-4 py-3 text-black">
        <div className="flex items-center justify-between gap-2">
          <span className="text-xs font-bold uppercase tracking-widest text-black font-mono-tech">
            WARNING &amp; EVIDENCE DETAIL
          </span>
          <span className="text-[11px] text-black font-mono-tech">{event.event_id}</span>
        </div>
        <div className="mt-1.5 flex flex-wrap items-center gap-2">
          <span className="text-sm font-bold text-black font-mono-tech">
            {event.tool}.{event.operation}
          </span>
          <span className="text-[11px] text-black font-mono-tech">
            ({event.latency_ms} ms)
          </span>
        </div>
      </div>

      {/* Body */}
      <div className="max-h-[590px] space-y-4 overflow-y-auto p-4 text-xs">
        <div className="flex flex-wrap items-center gap-2">
          <DecisionBadge decision={event.decision} />
          <SeverityBadge severity={event.severity} />
          <IncidentStatusBadge status={event.incident_status} />
          <span className="border border-[#17191C]/40 bg-[#A6B0B9] px-1.5 py-0.5 text-[10px] font-bold font-mono-tech">
            SECRETS REDACTED
          </span>
        </div>

        {/* Policy Reason & Safe Next Step */}
        <div className="panel-steel-flat space-y-2 p-3">
          <div>
            <div className="text-[10px] font-bold uppercase tracking-wider text-black">
              Policy Decision Reason ({event.policy_version})
            </div>
            <p className="mt-0.5 text-xs font-bold text-black">{event.reason}</p>
          </div>
          <div className="border-t border-[#17191C]/20 pt-2">
            <div className="text-[10px] font-bold uppercase tracking-wider text-black border border-black bg-[#D4AF7C] inline-block px-1.5 py-0.5">
              Safe Next Step
            </div>
            <p className="mt-1 font-medium text-black">{event.safe_next_step}</p>
          </div>
        </div>

        {/* Exact Target & Correlation */}
        <div className="panel-recessed space-y-2 p-3 font-mono-tech text-[11px]">
          <div className="grid grid-cols-3 gap-2">
            <span className="font-bold text-black">RESOURCE</span>
            <span className="col-span-2 break-all font-bold text-black">{event.resource}</span>
          </div>
          <div className="grid grid-cols-3 gap-2">
            <span className="font-bold text-black">PRINCIPAL</span>
            <span className="col-span-2 text-black">{event.principal}</span>
          </div>
          <div className="grid grid-cols-3 gap-2">
            <span className="font-bold text-black">AGENT</span>
            <span className="col-span-2 text-black">{event.agent_id}</span>
          </div>
          <div className="grid grid-cols-3 gap-2">
            <span className="font-bold text-black">SESSION / TASK</span>
            <span className="col-span-2 text-black">
              {event.session_id} / {event.task_id}
            </span>
          </div>
          <div className="grid grid-cols-3 gap-2">
            <span className="font-bold text-black">TIMESTAMP</span>
            <span className="col-span-2 text-black">{formatUtcTime(event.timestamp_utc)}</span>
          </div>
          <div className="grid grid-cols-3 gap-2">
            <span className="font-bold text-black">DATA LABELS</span>
            <span className="col-span-2 flex flex-wrap gap-1">
              {event.data_labels.length > 0 ? (
                event.data_labels.map((lbl) => (
                  <span key={lbl} className="border border-[#17191C] bg-[#9BA6B0] px-1 text-[10px]">
                    {lbl}
                  </span>
                ))
              ) : (
                <span>NONE</span>
              )}
            </span>
          </div>
        </div>

        {/* Provenance (Untrusted Data != Authorization) */}
        {event.provenance && (
          <div className="border-[1.5px] border-[#17191C] bg-[#9BA6B0] p-3">
            <div className="flex items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 text-[11px] font-bold uppercase tracking-wider text-black">
                <FileWarning className="h-3.5 w-3.5 text-black" />
                Source Provenance
              </span>
              <span className="border border-black bg-[#D4AF7C] px-1.5 py-0.5 text-[10px] font-bold text-black font-mono-tech">
                {event.provenance.trust_level}
              </span>
            </div>
            <div className="mt-1.5 font-mono-tech text-[11px] font-semibold text-black">
              {event.provenance.source_title} ({event.provenance.source_id})
            </div>
            {event.provenance.excerpt_redacted && (
              <p className="mt-1.5 border-l-2 border-[#FF4B32] pl-2 text-[11px] italic text-black">
                {event.provenance.excerpt_redacted}
              </p>
            )}
          </div>
        )}

        {/* ATEE / DTDE Indicators */}
        {(event.dtde.decoy_delivered || event.atee.strikes > 0 || event.atee.suspended) && (
          <div className="border-[1.5px] border-[#17191C] bg-[#E8D6C3] p-3 text-black">
            <div className="flex items-center justify-between">
              <span className="inline-flex items-center gap-1.5 text-[11px] font-bold uppercase tracking-wider text-black">
                <AlertOctagon className="h-3.5 w-3.5" /> ATEE / DTDE Containment
              </span>
              <span className="font-mono-tech text-[11px] font-bold">
                STRIKES: {event.atee.strikes}/3
              </span>
            </div>

            {event.dtde.decoy_delivered && (
              <p className="mt-2 text-[11px] text-black">
                <strong className="text-black">DTDE Decoy Delivered:</strong>{" "}
                {event.dtde.decoy_type} ({event.dtde.decoy_id}). Decoy payload withheld from logs &amp; UI.
              </p>
            )}

            {event.atee.reason && (
              <p className="mt-1.5 text-[11px] text-black">{event.atee.reason}</p>
            )}

            {event.atee.suspended && (
              <button
                type="button"
                disabled={recovering}
                onClick={() => onRecoverSession(event.session_id)}
                className="btn-coral mt-3 inline-flex w-full items-center justify-center gap-1.5 px-3 py-1.5 text-xs font-mono-tech disabled:opacity-60"
              >
                <RefreshCcw className="h-3.5 w-3.5" />
                {recovering ? "RECOVERING SESSION..." : `RECOVER SESSION (${event.session_id})`}
              </button>
            )}
          </div>
        )}

        {/* Redacted Arguments */}
        <div>
          <div className="mb-1 flex items-center justify-between">
            <span className="text-[10px] font-bold uppercase tracking-wider text-black">
              Redacted Arguments (Secrets Stripped)
            </span>
            <Lock className="h-3 w-3 text-black" />
          </div>
          <pre className="max-h-40 overflow-auto border border-[#17191C] bg-[#D9CBB0] p-2.5 text-[11px] text-black font-mono-tech">
            {JSON.stringify(event.arguments_redacted, null, 2)}
          </pre>
        </div>

        {/* Actions */}
        <div className="flex flex-wrap gap-2 pt-1">
          <button
            type="button"
            onClick={() => onOpenTimeline(event.session_id)}
            className="btn-ghost-steel inline-flex flex-1 items-center justify-center gap-1.5 px-3 py-2 text-xs font-mono-tech"
          >
            Correlated Timeline <ArrowRight className="h-3.5 w-3.5" />
          </button>
          {event.decision === "REQUIRE_APPROVAL" && (
            <button
              type="button"
              onClick={onOpenApprovals}
              className="btn-coral inline-flex flex-1 items-center justify-center gap-1.5 px-3 py-2 text-xs font-mono-tech"
            >
              <ShieldAlert className="h-3.5 w-3.5" /> Decide in Inbox
            </button>
          )}
        </div>
      </div>
    </aside>
  );
}
