import type { ApprovalStatus, DecisionType, IncidentStatus, SeverityLevel } from "@/types/security";

export function DecisionBadge({ decision }: { decision: DecisionType }) {
  const styles: Record<DecisionType, string> = {
    ALLOW: "bg-[#84909B] text-black border-[#17191C]",
    REQUIRE_APPROVAL: "bg-[#FF4B32]/25 text-black border-[#FF4B32]",
    DENY: "bg-[#D4AF7C] text-black border-[#17191C]",
    DENY_WITH_DECOY: "bg-[#FF4B32] text-black border-[#17191C]",
  };
  return (
    <span
      className={`inline-flex items-center gap-1.5 border px-2 py-0.5 text-[11px] font-bold tracking-wider uppercase font-mono-tech ${styles[decision]}`}
    >
      <span
        className={`h-1.5 w-1.5 rounded-full ${
          decision === "DENY" || decision === "DENY_WITH_DECOY"
            ? "bg-black"
            : "bg-[#17191C]"
        }`}
      />
      {decision}
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: SeverityLevel }) {
  const styles: Record<SeverityLevel, string> = {
    LOW: "border-[#17191C]/40 text-black bg-transparent",
    MEDIUM: "border-[#17191C] text-black bg-[#A6B0B9]",
    HIGH: "border-[#FF4B32] text-black bg-[#FF4B32]/30",
    CRITICAL: "border-[#17191C] text-black bg-[#D4AF7C]",
  };
  return (
    <span
      className={`inline-flex items-center border px-1.5 py-0.5 text-[10px] font-bold uppercase tracking-widest font-mono-tech ${styles[severity]}`}
    >
      {severity}
    </span>
  );
}

export function IncidentStatusBadge({ status }: { status: IncidentStatus }) {
  const isHot = status === "SUSPENDED" || status === "PENDING_APPROVAL";
  return (
    <span
      className={`inline-flex items-center border px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wider font-mono-tech ${
        isHot
          ? "border-[#FF4B32] bg-[#FF4B32]/20 text-black"
          : "border-[#17191C]/40 bg-[#84909B]/60 text-black"
      }`}
    >
      {status}
    </span>
  );
}

export function ApprovalStatusBadge({ status }: { status: ApprovalStatus }) {
  const styles: Record<ApprovalStatus, string> = {
    PENDING: "bg-[#FF4B32] text-black border-[#17191C]",
    APPROVED: "bg-[#84909B] text-black border-[#17191C]",
    REJECTED: "bg-[#D9CBB0] text-black border-[#17191C]",
    EXPIRED: "bg-[#E8D6C3] text-black border-[#17191C]",
    REPLAY_REJECTED: "bg-[#D4AF7C] text-black border-[#17191C]",
  };
  return (
    <span
      className={`inline-flex items-center border px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider font-mono-tech ${styles[status]}`}
    >
      {status}
    </span>
  );
}

export function formatUtcTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC");
}
