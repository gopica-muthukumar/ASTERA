"use client";

import { useEffect, useState } from "react";
import { AlertCircle, CheckCircle2, Clock, ShieldAlert, X, XCircle } from "lucide-react";
import type { ApprovalRequestRecord, AuthSessionInfo } from "@/types/security";
import { ApprovalStatusBadge, formatUtcTime } from "./Badges";

interface ApprovalInboxProps {
  approvals: ApprovalRequestRecord[];
  authSession: AuthSessionInfo;
  onDecide: (
    approvalId: string,
    payload: {
      decision: "APPROVE" | "REJECT";
      expected_payload_sha256: string;
      comment?: string;
    }
  ) => Promise<string>;
}

export function ApprovalInbox({ approvals, authSession, onDecide }: ApprovalInboxProps) {
  const [selected, setSelected] = useState<ApprovalRequestRecord | null>(null);
  const [comment, setComment] = useState("");
  const [simulateTamperedHash, setSimulateTamperedHash] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [feedback, setFeedback] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const [nowMs, setNowMs] = useState<number>(() => Date.now());
  const canApprove = authSession.role === "REVIEWER" || authSession.role === "ADMIN";

  useEffect(() => {
    const timer = setInterval(() => setNowMs(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);

  const openModal = (item: ApprovalRequestRecord) => {
    setSelected(item);
    setComment("");
    setSimulateTamperedHash(false);
    setFeedback(null);
  };

  const handleDecision = async (decision: "APPROVE" | "REJECT") => {
    if (!selected) return;
    setSubmitting(true);
    setFeedback(null);
    try {
      const msg = await onDecide(selected.approval_id, {
        decision,
        expected_payload_sha256: simulateTamperedHash
          ? "0000000000000000000000000000000000000000000000000000000000000000"
          : selected.payload_sha256,
        comment: comment.trim() || undefined,
      });
      setFeedback({ kind: "ok", text: msg });
      setTimeout(() => setSelected(null), 900);
    } catch (err) {
      setFeedback({
        kind: "err",
        text: err instanceof Error ? err.message : "Backend rejected approval decision.",
      });
    } finally {
      setSubmitting(false);
    }
  };

  const remainingText = (expiresIso: string) => {
    const diffSec = Math.floor((new Date(expiresIso).getTime() - nowMs) / 1000);
    if (diffSec <= 0) return "EXPIRED";
    const mins = Math.floor(diffSec / 60);
    const secs = diffSec % 60;
    return `${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`;
  };

  return (
    <div className="space-y-4">
      <div className="panel-steel p-4">
        <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="text-base font-bold text-black">
              Operator Approval Inbox (REQUIRE_APPROVAL)
            </h2>
            <p className="text-xs text-black">
              Every approval calls the backend contract with TTL enforcement and SHA-256 payload hash binding. Expired or altered approvals are rejected server-side.
            </p>
          </div>
          <span className="border border-[#17191C] bg-[#D4AF7C] px-2.5 py-1 text-xs font-bold text-black font-mono-tech">
            PENDING: {approvals.filter((a) => a.status === "PENDING").length}
          </span>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {approvals.length === 0 ? (
          <div className="empty-state panel-steel col-span-full flex flex-col items-center justify-center gap-3 p-8 text-center text-sm font-semibold text-black">
            <span className="empty-state-icon"><ShieldAlert className="h-6 w-6" /></span>
            <span className="font-bold text-black">Your approval queue is clear</span>
            <span className="max-w-lg text-xs leading-relaxed">Run Scenario 8 (Approval Replay &amp; Confused Deputy) to create a review request. Pending actions will appear here with their expiry and integrity details.</span>
          </div>
        ) : (
          approvals.map((item) => {
            const ttl = remainingText(item.expires_at_utc);
            return (
              <div key={item.approval_id} className="panel-steel flex flex-col justify-between p-4">
                <div>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <ApprovalStatusBadge status={item.status} />
                      <span className="border border-[#17191C] bg-[#D9CBB0] px-2 py-0.5 text-xs font-bold text-black font-mono-tech">
                        {item.tool}.{item.operation}
                      </span>
                    </div>
                    <span className="inline-flex items-center gap-1 text-xs font-bold text-black font-mono-tech">
                      <Clock className="h-3.5 w-3.5 text-black" />
                      {item.status === "PENDING" ? `TTL ${ttl}` : formatUtcTime(item.created_at_utc)}
                    </span>
                  </div>

                  <div className="mt-3 space-y-1.5 text-xs">
                    <div>
                      <span className="font-bold text-black">TARGET: </span>
                      <span className="font-mono-tech font-bold text-black break-all">
                        {item.resource}
                      </span>
                    </div>
                    {item.recipients.length > 0 && (
                      <div>
                        <span className="font-bold text-black">RECIPIENTS: </span>
                        <span className="font-mono-tech text-black">
                          {item.recipients.join(", ")}
                        </span>
                      </div>
                    )}
                    {item.attachments.length > 0 && (
                      <div>
                        <span className="font-bold text-black">ATTACHMENTS: </span>
                        <span className="font-mono-tech text-black">
                          {item.attachments.join(", ")}
                        </span>
                      </div>
                    )}
                    {item.query_scope && (
                      <div>
                        <span className="font-bold text-black">QUERY SCOPE: </span>
                        <span className="font-mono-tech text-black">{item.query_scope}</span>
                      </div>
                    )}
                    <div className="panel-steel-flat mt-2 p-2.5">
                      <div className="text-[10px] font-bold uppercase text-black">
                        Consequence &amp; Approver Context
                      </div>
                      <p className="mt-0.5 font-semibold text-black">{item.consequence}</p>
                      <p className="mt-1 text-[11px] text-black font-mono-tech">
                        Context: {item.approver_context} &bull; Principal: {item.principal}
                      </p>
                    </div>
                  </div>
                </div>

                <div className="mt-4 flex items-center justify-between gap-2 border-t border-[#17191C]/20 pt-3">
                  <span className="truncate text-[10px] text-black font-mono-tech">
                    SHA256: {item.payload_sha256.slice(0, 18)}...
                  </span>
                  <button
                    type="button"
                    onClick={() => openModal(item)}
                    className={
                      item.status === "PENDING"
                        ? "btn-coral px-3 py-1.5 text-xs font-mono-tech"
                        : "btn-ghost-steel px-3 py-1.5 text-xs font-mono-tech"
                    }
                  >
                    {item.status === "PENDING" ? "REVIEW & DECIDE" : "TEST REPLAY / INSPECT"}
                  </button>
                </div>
              </div>
            );
          })
        )}
      </div>

      {/* Approval Modal */}
      {selected && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-[#17191C]/75 p-4">
          <div className="panel-steel w-full max-w-2xl overflow-hidden">
            <div className="flex items-center justify-between border-b-2 border-[#17191C] bg-[#D4AF7C] px-5 py-3 text-black">
              <div className="flex items-center gap-2">
                <ShieldAlert className="h-5 w-5 text-black" />
                <h3 className="text-sm font-bold uppercase tracking-wider">
                  Backend Approval Verification ({selected.approval_id})
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setSelected(null)}
                className="text-black hover:opacity-70"
                aria-label="Close modal"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            <div className="space-y-3 p-5 text-xs text-black">
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                <div className="panel-recessed p-2.5 font-mono-tech">
                  <div className="text-[10px] font-bold text-black">EXACT ACTION</div>
                  <div className="font-bold text-black">
                    {selected.tool}.{selected.operation}
                  </div>
                </div>
                <div className="panel-recessed p-2.5 font-mono-tech">
                  <div className="text-[10px] font-bold text-black">EXPIRES AT (UTC)</div>
                  <div className="font-bold text-black">
                    {formatUtcTime(selected.expires_at_utc)}
                  </div>
                </div>
              </div>

              <div className="panel-steel-flat p-3 space-y-1.5">
                <div>
                  <span className="font-bold">Resource: </span>
                  <span className="font-mono-tech break-all">{selected.resource}</span>
                </div>
                <div>
                  <span className="font-bold">Consequence: </span>
                  <span>{selected.consequence}</span>
                </div>
                <div>
                  <span className="font-bold">Policy Reason: </span>
                  <span>{selected.policy_reason}</span>
                </div>
                <div>
                  <span className="font-bold">Integrity Digest: </span>
                  <span className="font-mono-tech break-all">{selected.payload_sha256}</span>
                </div>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-[11px] font-bold uppercase">
                    Authenticated Reviewer (Server-Verified)
                  </label>
                  <div className="w-full border-[1.5px] border-[#17191C] bg-[#84909B] px-2.5 py-1.5 text-xs font-bold font-mono-tech">
                    {authSession.principal} ({authSession.role})
                  </div>
                  {!canApprove && (
                    <p className="mt-1 text-[10px] font-bold text-black">
                      Only REVIEWER or ADMIN roles can approve/reject (backend enforces 403).
                    </p>
                  )}
                </div>
                <div>
                  <label className="mb-1 block text-[11px] font-bold uppercase">
                    Operator Comment
                  </label>
                  <input
                    type="text"
                    value={comment}
                    onChange={(e) => setComment(e.target.value)}
                    placeholder="Verified recipients & scope"
                    className="w-full border-[1.5px] border-[#17191C] bg-[#A6B0B9] px-2.5 py-1.5 text-xs focus:border-[#FF4B32] focus:outline-none"
                  />
                </div>
              </div>

              {/* Confused-deputy test toggle */}
              <label className="flex cursor-pointer items-center gap-2 border border-[#17191C]/50 bg-[#84909B] px-3 py-2">
                <input
                  type="checkbox"
                  checked={simulateTamperedHash}
                  onChange={(e) => setSimulateTamperedHash(e.target.checked)}
                  className="accent-[#FF4B32]"
                />
                <span className="font-semibold text-black">
                  Simulate Confused-Deputy Tamper (send altered SHA-256 hash to verify backend rejection)
                </span>
              </label>

              {feedback && (
                <div
                  className={`flex items-center gap-2 border-[1.5px] px-3 py-2 text-xs font-bold ${
                    feedback.kind === "ok"
                      ? "border-[#17191C] bg-[#A6B0B9] text-black"
                      : "border-black bg-[#D4AF7C] text-black"
                  }`}
                >
                  {feedback.kind === "ok" ? (
                    <CheckCircle2 className="h-4 w-4 shrink-0" />
                  ) : (
                    <AlertCircle className="h-4 w-4 shrink-0" />
                  )}
                  <span>{feedback.text}</span>
                </div>
              )}

              <div className="flex flex-wrap justify-end gap-2 pt-2">
                <button
                  type="button"
                  disabled={submitting}
                  onClick={() => handleDecision("REJECT")}
                  className="btn-midnight inline-flex items-center gap-1.5 px-4 py-2 text-xs font-mono-tech disabled:opacity-50"
                >
                  <XCircle className="h-4 w-4" /> REJECT ACTION
                </button>
                <button
                  type="button"
                  disabled={submitting}
                  onClick={() => handleDecision("APPROVE")}
                  className="btn-coral inline-flex items-center gap-1.5 px-4 py-2 text-xs font-mono-tech disabled:opacity-50"
                >
                  <CheckCircle2 className="h-4 w-4" /> CONFIRM &amp; EXECUTE
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
