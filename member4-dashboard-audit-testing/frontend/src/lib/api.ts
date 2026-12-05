import type {
  AgentExternalSourceInput,
  AgentRunResult,
  ApprovalRequestRecord,
  AuditEventRecord,
  AuthSessionInfo,
  DashboardSummaryMetrics,
  HealthResponse,
  ScenarioMetadata,
  ScenarioRunResponse,
} from "@/types/security";

const API_BASE =
  process.env.NEXT_PUBLIC_API_BASE_URL?.replace(/\/$/, "") || "http://127.0.0.1:8000";

const TOKEN_STORAGE_KEY = "lsg_auth_token";
let memoryToken: string | null = null;
let unauthorizedHandler: (() => void) | null = null;

export function setAuthToken(token: string | null): void {
  memoryToken = token;
  if (typeof window !== "undefined") {
    if (token) {
      window.sessionStorage.setItem(TOKEN_STORAGE_KEY, token);
    } else {
      window.sessionStorage.removeItem(TOKEN_STORAGE_KEY);
    }
  }
}

export function getAuthToken(): string | null {
  if (memoryToken) return memoryToken;
  if (typeof window !== "undefined") {
    memoryToken = window.sessionStorage.getItem(TOKEN_STORAGE_KEY);
    return memoryToken;
  }
  return null;
}

export function setOnUnauthorized(handler: (() => void) | null): void {
  unauthorizedHandler = handler;
}

async function apiFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const token = getAuthToken();
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...((init?.headers as Record<string, string> | undefined) ?? {}),
  };
  if (token && !headers.Authorization) {
    headers.Authorization = `Bearer ${token}`;
  }

  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers,
    cache: "no-store",
  });

  if (res.status === 401 && path !== "/api/auth/login") {
    setAuthToken(null);
    if (unauthorizedHandler) unauthorizedHandler();
  }

  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const errBody = await res.json();
      if (typeof errBody?.detail === "string") {
        detail = errBody.detail;
      } else if (errBody?.detail?.reason) {
        detail = String(errBody.detail.reason);
      } else if (errBody?.message) {
        detail = String(errBody.message);
      }
    } catch {
      // keep HTTP status fallback
    }
    throw new Error(detail);
  }
  return res.json() as Promise<T>;
}

export const lsgApi = {
  login: async (principal: string, password: string): Promise<AuthSessionInfo> => {
    const res = await apiFetch<AuthSessionInfo>("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ principal, password }),
    });
    if (res.access_token) {
      setAuthToken(res.access_token);
    }
    return res;
  },
  me: () => apiFetch<AuthSessionInfo>("/api/auth/me"),
  logout: async () => {
    try {
      await apiFetch<{ logged_out: boolean }>("/api/auth/logout", { method: "POST" });
    } finally {
      setAuthToken(null);
    }
  },
  getHealth: () => apiFetch<HealthResponse>("/api/v1/health"),
  getSummaryMetrics: () => apiFetch<DashboardSummaryMetrics>("/api/v1/metrics/summary"),
  listAuditEvents: (params?: {
    decision?: string;
    severity?: string;
    tool?: string;
    search?: string;
    limit?: number;
  }) => {
    const query = new URLSearchParams();
    if (params?.decision && params.decision !== "ALL") query.set("decision", params.decision);
    if (params?.severity && params.severity !== "ALL") query.set("severity", params.severity);
    if (params?.tool && params.tool !== "ALL") query.set("tool", params.tool);
    if (params?.search?.trim()) query.set("search", params.search.trim());
    if (params?.limit) query.set("limit", String(params.limit));
    const qs = query.toString();
    return apiFetch<AuditEventRecord[]>(`/api/v1/audit/events${qs ? `?${qs}` : ""}`);
  },
  getCorrelatedTimeline: (params: {
    session_id?: string;
    task_id?: string;
    incident_id?: string;
    request_id?: string;
  }) => {
    const query = new URLSearchParams();
    if (params.session_id) query.set("session_id", params.session_id);
    if (params.task_id) query.set("task_id", params.task_id);
    if (params.incident_id) query.set("incident_id", params.incident_id);
    if (params.request_id) query.set("request_id", params.request_id);
    return apiFetch<AuditEventRecord[]>(`/api/v1/audit/timeline?${query.toString()}`);
  },
  listApprovals: (status?: string) => {
    const qs = status && status !== "ALL" ? `?status=${encodeURIComponent(status)}` : "";
    return apiFetch<ApprovalRequestRecord[]>(`/api/v1/approvals${qs}`);
  },
  submitApprovalDecision: (
    approvalId: string,
    body: {
      decision: "APPROVE" | "REJECT";
      expected_payload_sha256: string;
      comment?: string;
    }
  ) =>
    apiFetch<{
      approval: ApprovalRequestRecord;
      audit_event: AuditEventRecord;
      execution_status: string;
      message: string;
    }>(`/api/v1/approvals/${approvalId}/decision`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  listScenarios: () => apiFetch<ScenarioMetadata[]>("/api/v1/scenarios"),
  runScenario: (scenarioId: string) =>
    apiFetch<ScenarioRunResponse>(`/api/v1/scenarios/${scenarioId}/run`, {
      method: "POST",
    }),
  recoverSession: (
    sessionId: string,
    reviewNotes = "Authorized SecOps reviewer verified clean least-privilege recovery."
  ) =>
    apiFetch<AuditEventRecord>(
      `/api/v1/atee/sessions/${encodeURIComponent(sessionId)}/recover`,
      {
        method: "POST",
        body: JSON.stringify({ review_notes: reviewNotes }),
      }
    ),
  runAgentTask: (payload: {
    task_id?: string;
    session_id?: string;
    instruction: string;
    external_sources?: AgentExternalSourceInput[];
  }) =>
    apiFetch<AgentRunResult>("/api/v1/agent/run", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  resumeAgentTask: (taskId: string) =>
    apiFetch<AgentRunResult>(`/api/v1/agent/tasks/${encodeURIComponent(taskId)}/resume`, {
      method: "POST",
    }),
};
