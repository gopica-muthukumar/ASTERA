"use client";

import { useState } from "react";
import { KeyRound, Lock, ShieldAlert } from "lucide-react";
import { lsgApi } from "@/lib/api";
import type { AuthSessionInfo } from "@/types/security";

interface LoginPanelProps {
  onLoggedIn: (session: AuthSessionInfo) => void;
}

const DEMO_ACCOUNTS: Array<{
  principal: string;
  password: string;
  role: string;
  tenant: string;
  note: string;
}> = [
    {
      principal: "demo_reviewer",
      password: "ReviewerDemo!Pass2026",
      role: "REVIEWER",
      tenant: "tenant_alpha",
      note: "Approve/Reject inbox, recover ATEE sessions, inspect audit trail",
    },
    {
      principal: "demo_agent",
      password: "AgentDemo!Pass2026",
      role: "AGENT",
      tenant: "tenant_alpha",
      note: "Propose actions & run Agent Console workflows",
    },
    {
      principal: "demo_user",
      password: "UserDemo!Pass2026",
      role: "USER",
      tenant: "tenant_alpha",
      note: "Standard analyst user (cannot approve or alter policies)",
    },
    {
      principal: "demo_admin",
      password: "AdminDemo!Pass2026",
      role: "ADMIN",
      tenant: "tenant_alpha",
      note: "Full tenant admin, policy config, reviewer & recovery",
    },
    {
      principal: "tenant_beta_user",
      password: "BetaDemo!Pass2026",
      role: "USER",
      tenant: "tenant_beta",
      note: "Isolated Tenant Beta principal (cross-tenant access blocked)",
    },
  ];

export function LoginPanel({ onLoggedIn }: LoginPanelProps) {
  const [principal, setPrincipal] = useState("demo_reviewer");
  const [password, setPassword] = useState("ReviewerDemo!Pass2026");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      const session = await lsgApi.login(principal.trim(), password);
      onLoggedIn(session);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Authentication failed. Ensure unified FastAPI backend is running on port 8000."
      );
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-[#929DA7] px-4 py-10 text-black">
      <div className="panel-steel w-full max-w-2xl overflow-hidden">
        <div className="border-b-2 border-[#17191C] bg-[#D4AF7C] px-6 py-4 text-black">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center border border-black bg-[#D9CBB0] text-black">
              <ShieldAlert className="h-5 w-5" />
            </div>
            <div>
              <h1 className="text-base font-bold tracking-wider uppercase text-black">
                Live Security Guard — Operator &amp; Agent Login
              </h1>
              <p className="text-xs text-black">
                Server-side Bearer session authentication (PBKDF2-HMAC-SHA256 + RBAC + Tenant Isolation)
              </p>
            </div>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-6 p-6 md:grid-cols-12">
          <form onSubmit={handleSubmit} className="space-y-4 md:col-span-6">
            <div>
              <label className="block text-[11px] font-bold uppercase tracking-wider text-black">
                Principal
              </label>
              <input
                type="text"
                value={principal}
                onChange={(e) => setPrincipal(e.target.value)}
                required
                className="mt-1 w-full border-[1.5px] border-[#17191C] bg-[#A6B0B9] px-3 py-2 text-xs font-bold text-black font-mono-tech focus:border-[#FF4B32] focus:outline-none"
              />
            </div>

            <div>
              <label className="block text-[11px] font-bold uppercase tracking-wider text-black">
                Password
              </label>
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
                className="mt-1 w-full border-[1.5px] border-[#17191C] bg-[#A6B0B9] px-3 py-2 text-xs font-bold text-black font-mono-tech focus:border-[#FF4B32] focus:outline-none"
              />
            </div>

            {error && (
              <div className="border-2 border-black bg-[#D4AF7C] px-3 py-2 text-xs font-bold text-black font-mono-tech">
                {error}
              </div>
            )}

            <button
              type="submit"
              disabled={submitting}
              className="btn-coral inline-flex w-full items-center justify-center gap-2 px-4 py-2.5 text-xs font-mono-tech disabled:opacity-50"
            >
              <Lock className="h-3.5 w-3.5" />
              {submitting ? "AUTHENTICATING..." : "SIGN IN TO SECURITY GUARD"}
            </button>
          </form>

          <div className="space-y-2 border-t border-[#17191C]/25 pt-4 md:col-span-6 md:border-t-0 md:border-l md:pt-0 md:pl-6">
            <div className="flex items-center gap-1.5 text-[11px] font-bold uppercase tracking-wider text-black">
              <KeyRound className="h-3.5 w-3.5 text-black" />
              Synthetic Demo Accounts
            </div>
            <p className="text-[11px] text-black">
              Click any synthetic demonstration account below to populate credentials:
            </p>
            <div className="space-y-1.5">
              {DEMO_ACCOUNTS.map((acct) => (
                <button
                  key={acct.principal}
                  type="button"
                  onClick={() => {
                    setPrincipal(acct.principal);
                    setPassword(acct.password);
                    setError(null);
                  }}
                  className="w-full border border-[#17191C]/45 bg-[#9BA6B0] px-2.5 py-2 text-left text-black transition-colors hover:border-[#FF4B32] hover:bg-[#A6B0B9]"
                >
                  <div className="flex items-center justify-between text-xs font-bold font-mono-tech">
                    <span>{acct.principal}</span>
                    <span className="border border-black bg-[#D4AF7C] px-1.5 py-0.5 text-[10px] text-black">
                      {acct.role} &bull; {acct.tenant}
                    </span>
                  </div>
                  <div className="mt-0.5 text-[10px] text-black">{acct.note}</div>
                </button>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

