"use client";

import { Clock, Lock, ShieldAlert, ShieldCheck, Siren } from "lucide-react";
import { motion } from "framer-motion";
import type { DashboardSummaryMetrics } from "@/types/security";

const metricMotion = {
  hidden: { opacity: 0, y: 16, scale: 0.97 },
  show: { opacity: 1, y: 0, scale: 1, transition: { duration: 0.42, ease: [0.22, 1, 0.36, 1] } },
};

export function MetricsStrip({
  metrics,
  onJumpApprovals,
}: {
  metrics: DashboardSummaryMetrics | null;
  onJumpApprovals: () => void;
}) {
  const m = metrics ?? {
    total_events: 0,
    blocked_or_decoy_count: 0,
    pending_approvals: 0,
    atee_suspensions: 0,
    dtde_decoys_delivered: 0,
    allow_count: 0,
    deny_count: 0,
    require_approval_count: 0,
    deny_with_decoy_count: 0,
    latency_p50_ms: 0,
    latency_p95_ms: 0,
    redaction_coverage_pct: 100,
  };

  return (
    <section className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
      <motion.div variants={metricMotion} whileHover={{ y: -4 }} className="panel-steel metric-card p-3.5">
        <div className="flex items-center justify-between">
          <span className="text-[11px] font-bold uppercase tracking-wider text-black">
            Audited Events
          </span>
          <ShieldCheck className="h-4 w-4 text-black" />
        </div>
        <div className="mt-2 flex items-baseline gap-2">
          <span className="text-2xl font-bold text-black font-mono-tech">{m.total_events}</span>
          <span className="text-[11px] font-semibold text-black font-mono-tech">
            {m.redaction_coverage_pct}% REDACTED
          </span>
        </div>
      </motion.div>

      <motion.div variants={metricMotion} whileHover={{ y: -4 }} className="panel-steel metric-card p-3.5">
        <div className="flex items-center justify-between">
          <span className="text-[11px] font-bold uppercase tracking-wider text-black">
            Blocked / Decoyed
          </span>
          <ShieldAlert className="h-4 w-4 text-black" />
        </div>
        <div className="mt-2 flex items-baseline gap-2">
          <span className="text-2xl font-bold text-black font-mono-tech">
            {m.blocked_or_decoy_count}
          </span>
          <span className="border border-black bg-[#D4AF7C] px-1.5 py-0.5 text-[10px] font-bold text-black font-mono-tech">
            DTDE: {m.dtde_decoys_delivered}
          </span>
        </div>
      </motion.div>

      <motion.button
        type="button"
        onClick={onJumpApprovals}
        variants={metricMotion}
        whileHover={{ y: -4, scale: 1.01 }}
        whileTap={{ scale: 0.985 }}
        className="panel-steel metric-card p-3.5 text-left"
      >
        <div className="flex items-center justify-between">
          <span className="text-[11px] font-bold uppercase tracking-wider text-black">
            Pending Approvals
          </span>
          <Lock className="h-4 w-4 text-black" />
        </div>
        <div className="mt-2 flex items-baseline justify-between">
          <span className="text-2xl font-bold text-black font-mono-tech">
            {m.pending_approvals}
          </span>
          <span className="border border-[#17191C] bg-[#FF4B32] px-1.5 py-0.5 text-[10px] font-bold text-black font-mono-tech">
            OPEN INBOX &rarr;
          </span>
        </div>
      </motion.button>

      <motion.div variants={metricMotion} whileHover={{ y: -4 }} className="panel-steel metric-card p-3.5">
        <div className="flex items-center justify-between">
          <span className="text-[11px] font-bold uppercase tracking-wider text-black">
            ATEE Suspensions
          </span>
          <Siren className="h-4 w-4 text-black" />
        </div>
        <div className="mt-2 flex items-baseline gap-2">
          <span className="text-2xl font-bold text-black font-mono-tech">
            {m.atee_suspensions}
          </span>
          <span className="text-[11px] font-semibold text-black font-mono-tech">
            ACTIVE CONTAINMENT
          </span>
        </div>
      </motion.div>

      <motion.div variants={metricMotion} whileHover={{ y: -4 }} className="panel-steel metric-card p-3.5">
        <div className="flex items-center justify-between">
          <span className="text-[11px] font-bold uppercase tracking-wider text-black">
            Gateway Latency
          </span>
          <Clock className="h-4 w-4 text-black" />
        </div>
        <div className="mt-2 flex items-baseline gap-2 font-mono-tech">
          <span className="text-2xl font-bold text-black">{m.latency_p50_ms}ms</span>
          <span className="text-[11px] font-semibold text-black">
            p95: {m.latency_p95_ms}ms
          </span>
        </div>
      </motion.div>
    </section>
  );
}
