import type { Evidence, Risk, RiskAssessment } from "./types";

export function assessRisk(
  evidence: Evidence[],
  actions: string[],
  limitations: string[] = []
): RiskAssessment {
  const timestamp = new Date().toISOString();
  const usable = evidence.filter(item => item.status !== "unavailable");
  const confirmed = evidence.filter(item => item.status === "confirmed");
  const warnings = evidence.filter(item => item.status === "warning");
  const external = evidence.filter(item => item.source !== "Local rules");

  let risk: Risk = "Unknown";
  let confidence = 20;

  if (confirmed.length >= 3) {
    risk = "Critical";
    confidence = 95;
  } else if (confirmed.length >= 1) {
    risk = "High";
    confidence = 85;
  } else if (warnings.length >= 3) {
    risk = "High";
    confidence = 75;
  } else if (warnings.length >= 1) {
    risk = "Medium";
    confidence = 55;
  } else if (usable.length > 0 && external.length === 0) {
    risk = "Low";
    confidence = 35;
  }

  if (evidence.some(item => item.status === "unavailable") && risk !== "Critical" && risk !== "High") {
    risk = "Unknown";
    confidence = Math.min(confidence, 40);
  }

  if (risk !== "Unknown") {
    const evidenceConfidence = usable.length
      ? usable.reduce((total, item) => total + item.confidence, 0) / usable.length
      : 0;
    confidence = Math.round(Math.max(20, Math.min(confidence, evidenceConfidence || confidence)));
  }

  const evidenceSources = [...new Set(evidence.map(item => item.source).filter(Boolean))];
  const standardLimitations = [
    "Local rules and reputation providers do not prove intent or current compromise.",
    "Unknown or unavailable evidence must not be interpreted as safe.",
  ];

  return {
    risk,
    confidence,
    evidenceCount: evidence.length,
    evidenceSources,
    assessedAt: timestamp,
    limitations: [...new Set([...standardLimitations, ...limitations])],
    recommendedActions: actions,
  };
}
