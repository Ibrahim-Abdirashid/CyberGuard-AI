export type Kind = "email" | "url" | "ip";
export type Risk = "Critical" | "High" | "Medium" | "Low" | "Unknown";
export type EvidenceSeverity = "critical" | "high" | "medium" | "low" | "info" | "unavailable";
export type Evidence = {
  id: string;
  category: string;
  title: string;
  description: string;
  detail: string;
  source: string;
  severity: EvidenceSeverity;
  status: "warning" | "info" | "confirmed" | "unavailable";
  timestamp: string;
  confidence: number;
  providerHttpStatus?: number;
  rawResultReference?: string;
};
export type RiskAssessment = {
  risk: Risk;
  confidence: number;
  evidenceCount: number;
  evidenceSources: string[];
  assessedAt: string;
  limitations: string[];
  recommendedActions: string[];
};
export type TimelineStatus = "complete" | "running" | "blocked" | "failed";
export type InvestigationTimelineEvent = {
  id: string;
  label: string;
  detail: string;
  status: TimelineStatus;
  timestamp: string;
};
export type AgentToolTrace = {
  toolCallId: string;
  toolName: string;
  status: "executed" | "failed";
  evidenceIds: string[];
};
export type Report = {
  id: string;
  kind: Kind;
  created: string;
  mode: "live";
  risk: Risk;
  summary: string;
  evidence: Evidence[];
  actions: string[];
  agentText?: string;
  tools: string[];
  toolTrace: AgentToolTrace[];
  assessment: RiskAssessment;
  timeline: InvestigationTimelineEvent[];
};
export type Config = {
  gemini: boolean;
  virustotal: boolean;
  abuseipdb: boolean;
  rdap: boolean;
  verified?: { gemini: boolean; virustotal: boolean; abuseipdb: boolean; rdap: boolean };
  verification?: "credentials-configured-only"|"live-tested";
};
