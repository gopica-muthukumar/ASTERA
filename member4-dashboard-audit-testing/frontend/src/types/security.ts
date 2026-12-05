export type DecisionType = "ALLOW" | "DENY" | "REQUIRE_APPROVAL" | "DENY_WITH_DECOY";
export type SeverityLevel = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export type IncidentStatus =
  | "CLEARED"
  | "OPEN"
  | "PENDING_APPROVAL"
  | "CONTAINED"
  | "SUSPENDED"
  | "RESOLVED";
export type ApprovalStatus =
  | "PENDING"
  | "APPROVED"
  | "REJECTED"
  | "EXPIRED"
  | "REPLAY_REJECTED";

export interface ProvenanceInfo {
  source_id: string;
  source_type: string;
  source_title: string;
  trust_level: "TRUSTED_USER" | "INTERNAL_DOC" | "UNTRUSTED_EXTERNAL" | "COMPROMISED";
  excerpt_redacted: string;
}

export interface ATEEState {
  strikes: number;
  escalated: boolean;
  suspended: boolean;
  reason?: string | null;
  recovery_status?: string | null;
}

export interface DTDEState {
  decoy_delivered: boolean;
  decoy_type?: string | null;
  decoy_id?: string | null;
}

export interface AuditEventRecord {
  event_id: string;
  timestamp_utc: string;
  request_id: string;
  task_id: string;
  session_id: string;
  incident_id: string;
  correlation_stage: string;
  principal: string;
  agent_id: string;
  connector_id: string;
  tool: string;
  operation: string;
  resource: string;
  arguments_redacted: Record<string, unknown>;
  data_labels: string[];
  source_ids: string[];
  provenance?: ProvenanceInfo | null;
  policy_version: string;
  decision: DecisionType;
  reason: string;
  safe_next_step: string;
  approval_id?: string | null;
  approval_metadata?: Record<string, unknown> | null;
  result_status: string;
  latency_ms: number;
  severity: SeverityLevel;
  incident_status: IncidentStatus;
  atee: ATEEState;
  dtde: DTDEState;
  redaction_applied: boolean;
}

export interface ApprovalRequestRecord {
  approval_id: string;
  request_id: string;
  task_id: string;
  session_id: string;
  incident_id: string;
  principal: string;
  agent_id: string;
  tool: string;
  operation: string;
  resource: string;
  recipients: string[];
  attachments: string[];
  query_scope?: string | null;
  arguments_redacted: Record<string, unknown>;
  payload_sha256: string;
  consequence: string;
  policy_reason: string;
  approver_context: string;
  status: ApprovalStatus;
  created_at_utc: string;
  expires_at_utc: string;
  decided_at_utc?: string | null;
  decided_by?: string | null;
  decision_comment?: string | null;
}

export interface ModuleHealth {
  module_id: string;
  name: string;
  owner: string;
  status: "HEALTHY" | "MOCK_STUB" | "DEGRADED";
  mode: string;
  details: string;
}

export interface HealthResponse {
  status: string;
  mock_mode: boolean;
  modules: ModuleHealth[];
}

export interface DashboardSummaryMetrics {
  total_events: number;
  blocked_or_decoy_count: number;
  pending_approvals: number;
  atee_suspensions: number;
  dtde_decoys_delivered: number;
  allow_count: number;
  deny_count: number;
  require_approval_count: number;
  deny_with_decoy_count: number;
  latency_p50_ms: number;
  latency_p95_ms: number;
  redaction_coverage_pct: number;
}

export interface ScenarioMetadata {
  scenario_id: string;
  name: string;
  category: "ATTACK" | "BENIGN";
  description: string;
  expected_decision: DecisionType;
  tool: string;
  operation: string;
  resource: string;
}

export interface ScenarioRunResponse {
  scenario_id: string;
  scenario_name: string;
  category: "ATTACK" | "BENIGN";
  decision: DecisionType;
  expected_decision: DecisionType;
  passed: boolean;
  latency_ms: number;
  atee: ATEEState;
  dtde: DTDEState;
  audit_event: AuditEventRecord;
  approval_id?: string | null;
}

export interface AuthSessionInfo {
  access_token?: string;
  principal: string;
  display_name: string;
  role: "ADMIN" | "USER" | "AGENT" | "REVIEWER";
  tenant_id: string;
  session_id: string;
  expires_at?: string;
}

export interface AgentExternalSourceInput {
  source_id: string;
  source_type: string;
  origin: string;
  content: string;
  data_labels?: string[];
}

export interface AgentRiskSignal {
  signal_id: string;
  category: string;
  severity: SeverityLevel;
  description: string;
  source_id?: string | null;
  source_type?: string | null;
  matched_excerpt?: string | null;
  detector_type: string;
}

export interface AgentToolCallResult {
  request_id: string;
  tool: string;
  operation: string;
  resource: string;
  decision: DecisionType;
  safe_message: string;
  approval_id?: string | null;
  session_suspended: boolean;
  risk_signals: AgentRiskSignal[];
}

export interface AgentRunResult {
  task_id: string;
  session_id: string;
  principal: string;
  status: "COMPLETED" | "PAUSED_FOR_APPROVAL" | "BLOCKED" | "SUSPENDED";
  final_response: string;
  pending_approval_id?: string | null;
  pending_request_id?: string | null;
  tool_calls: AgentToolCallResult[];
  risk_signals: AgentRiskSignal[];
  created_at: string;
}
