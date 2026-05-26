import type { PermissionsReport } from "./permissions";
import type { SecretFinding } from "./secrets-rules";

export interface DexStat {
  name:        string;
  stringCount: number;
}

export type OverallRisk = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "NONE";

export interface FullReport {
  meta: {
    packageName:       string;
    targetSdkVersion:  number | null;
    generatedAt:       string;
    toolVersion:       string;
    dexFiles:          DexStat[];
  };
  summary: {
    overallRisk:  OverallRisk;
    permissions:  { CRITICAL: number; HIGH: number; MEDIUM: number; LOW: number };
    secrets:      { high: number; medium: number; low: number; total: number };
  };
  permissions:  PermissionsReport;
  secrets:      SecretFinding[];
}

function computeOverallRisk(
  p:             { CRITICAL: number; HIGH: number; MEDIUM: number; LOW: number },
  secretsHigh:   number,
  secretsMedium: number,
  secretsLow:    number,
): OverallRisk {
  // A high-confidence secret (>80%) is treated as CRITICAL.
  if (p.CRITICAL > 0 || secretsHigh   > 0) return "CRITICAL";
  if (p.HIGH     > 0 || secretsMedium > 0) return "HIGH";
  if (p.MEDIUM   > 0 || secretsLow    > 0) return "MEDIUM";
  if (p.LOW      > 0)                      return "LOW";
  return "NONE";
}

export function buildFullReport(
  permissions: PermissionsReport,
  secrets:     SecretFinding[],
  dexStats:    DexStat[],
): FullReport {
  const high   = secrets.filter((s) => s.confidence > 80).length;
  const medium = secrets.filter((s) => s.confidence > 50 && s.confidence <= 80).length;
  const low    = secrets.filter((s) => s.confidence <= 50).length;

  return {
    meta: {
      packageName:      permissions.packageName,
      targetSdkVersion: permissions.targetSdkVersion,
      generatedAt:      new Date().toISOString(),
      toolVersion:      "0.4.0",
      dexFiles:         dexStats,
    },
    summary: {
      overallRisk:  computeOverallRisk(permissions.summary, high, medium, low),
      permissions:  permissions.summary,
      secrets:      { high, medium, low, total: secrets.length },
    },
    permissions,
    secrets,
  };
}

export function exportJson(report: FullReport): string {
  return JSON.stringify(report, null, 2);
}

/**
 * Trigger a browser file-download of the JSON report.
 * Appending the <a> to <body> before clicking is required for Firefox.
 */
export function downloadReport(report: FullReport): void {
  const date    = new Date().toISOString().slice(0, 10);           // YYYY-MM-DD
  const safePkg = report.meta.packageName.replace(/[^a-zA-Z0-9.-]/g, "_");
  const json    = exportJson(report);
  const blob    = new Blob([json], { type: "application/json" });
  const url     = URL.createObjectURL(blob);
  const a       = document.createElement("a");
  a.href        = url;
  a.download    = `apk-audit-${safePkg}-${date}.json`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}
