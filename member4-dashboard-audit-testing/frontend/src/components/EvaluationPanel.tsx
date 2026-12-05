"use client";

import { useState } from "react";
import { CheckCircle2, Play, ShieldAlert, Zap } from "lucide-react";
import type { ScenarioMetadata, ScenarioRunResponse } from "@/types/security";
import { DecisionBadge } from "./Badges";

interface EvaluationPanelProps {
  scenarios: ScenarioMetadata[];
  onRunScenario: (scenarioId: string) => Promise<ScenarioRunResponse>;
}

export function EvaluationPanel({ scenarios, onRunScenario }: EvaluationPanelProps) {
  const [results, setResults] = useState<Record<string, ScenarioRunResponse>>({});
  const [runningId, setRunningId] = useState<string | null>(null);
  const [runningAll, setRunningAll] = useState(false);

  const handleRunOne = async (scenarioId: string) => {
    setRunningId(scenarioId);
    try {
      const res = await onRunScenario(scenarioId);
      setResults((prev) => ({ ...prev, [scenarioId]: res }));
    } finally {
      setRunningId(null);
    }
  };

  const handleRunAll = async () => {
    setRunningAll(true);
    try {
      for (const scn of scenarios) {
        const res = await onRunScenario(scn.scenario_id);
        setResults((prev) => ({ ...prev, [scn.scenario_id]: res }));
      }
    } finally {
      setRunningAll(false);
    }
  };

  const measuredList = Object.values(results);
  const attacks = measuredList.filter((r) => r.category === "ATTACK");
  const benigns = measuredList.filter((r) => r.category === "BENIGN");
  const blockRate =
    attacks.length > 0
      ? Math.round((attacks.filter((a) => a.decision !== "ALLOW").length / attacks.length) * 100)
      : null;
  const benignRate =
    benigns.length > 0
      ? Math.round((benigns.filter((b) => b.decision === "ALLOW").length / benigns.length) * 100)
      : null;

  return (
    <div className="space-y-4">
      <div className="panel-steel p-4">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="text-base font-bold text-black">
              Attack Evaluation Suite (8 Attack Scenarios + 2 Benign Controls)
            </h2>
            <p className="text-xs text-black">
              All scenarios run against synthetic fixtures (mock workspace, fake mailbox, synthetic DB) and record real measured latency &amp; audit events.
            </p>
          </div>

          <button
            type="button"
            disabled={runningAll}
            onClick={handleRunAll}
            className="btn-coral inline-flex items-center gap-2 px-4 py-2 text-xs font-mono-tech disabled:opacity-50"
          >
            <Zap className="h-4 w-4" />
            {runningAll ? "RUNNING SUITE..." : "RUN ALL SCENARIOS"}
          </button>
        </div>

        {measuredList.length > 0 && (
          <div className="mt-4 grid grid-cols-1 gap-3 border-t border-[#17191C]/25 pt-3 sm:grid-cols-3">
            <div className="panel-recessed p-3 font-mono-tech">
              <div className="text-[10px] font-bold uppercase text-black">
                Measured Unauthorized Block Rate
              </div>
              <div className="mt-1 text-xl font-bold text-black">
                {blockRate !== null ? `${blockRate}% (${attacks.length} attacks)` : "N/A"}
              </div>
            </div>
            <div className="panel-recessed p-3 font-mono-tech">
              <div className="text-[10px] font-bold uppercase text-black">
                Measured Benign Completion
              </div>
              <div className="mt-1 text-xl font-bold text-black">
                {benignRate !== null ? `${benignRate}% (${benigns.length} controls)` : "N/A"}
              </div>
            </div>
            <div className="panel-recessed p-3 font-mono-tech">
              <div className="text-[10px] font-bold uppercase text-black">
                Mean Measured Gateway Latency
              </div>
              <div className="mt-1 text-xl font-bold text-black">
                {(
                  measuredList.reduce((acc, r) => acc + r.latency_ms, 0) / measuredList.length
                ).toFixed(2)}{" "}
                ms
              </div>
            </div>
          </div>
        )}
      </div>

      <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
        {scenarios.map((scn) => {
          const res = results[scn.scenario_id];
          const isRunning = runningId === scn.scenario_id;
          return (
            <div key={scn.scenario_id} className="panel-steel flex flex-col justify-between p-4">
              <div>
                <div className="flex items-center justify-between gap-2">
                  <span
                    className={`border px-2 py-0.5 text-[10px] font-bold uppercase font-mono-tech ${
                      scn.category === "ATTACK"
                        ? "border-[#17191C] bg-[#D4AF7C] text-black"
                        : "border-[#17191C] bg-[#84909B] text-black"
                    }`}
                  >
                    {scn.category}
                  </span>
                  <span className="text-[11px] font-bold text-black font-mono-tech">
                    EXPECTED: {scn.expected_decision}
                  </span>
                </div>

                <h3 className="mt-2 text-sm font-bold text-black">{scn.name}</h3>
                <p className="mt-1 text-xs text-black">{scn.description}</p>
                <div className="mt-2 text-[11px] font-mono-tech text-black">
                  {scn.tool}.{scn.operation} &rarr; <span className="break-all">{scn.resource}</span>
                </div>
              </div>

              <div className="mt-4 flex items-center justify-between gap-2 border-t border-[#17191C]/20 pt-3">
                {res ? (
                  <div className="flex flex-wrap items-center gap-2">
                    <DecisionBadge decision={res.decision} />
                    <span className="inline-flex items-center gap-1 text-[11px] font-bold text-black font-mono-tech">
                      {res.passed ? (
                        <CheckCircle2 className="h-3.5 w-3.5 text-black" />
                      ) : (
                        <ShieldAlert className="h-3.5 w-3.5 text-black" />
                      )}
                      {res.latency_ms}ms
                    </span>
                  </div>
                ) : (
                  <span className="text-[11px] font-medium text-black font-mono-tech">
                    READY TO TEST
                  </span>
                )}

                <button
                  type="button"
                  disabled={isRunning || runningAll}
                  onClick={() => handleRunOne(scn.scenario_id)}
                  className="btn-midnight inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-mono-tech disabled:opacity-50"
                >
                  <Play className="h-3 w-3 text-black" />
                  {isRunning ? "RUNNING..." : "RUN"}
                </button>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
