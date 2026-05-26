import { useCallback, useState } from "react";
import * as Comlink from "comlink";
import { parseAxml } from "./lib/axml";
import { analyzePermissions } from "./lib/permissions";
import { buildFullReport, downloadReport } from "./lib/report";
import type { FullReport, OverallRisk } from "./lib/report";
import type { ProcessApkResult } from "./workers/unzip.worker";
import { Dropzone } from "./components/Dropzone";
import { ReportView } from "./components/ReportView";
import { SecretsView } from "./components/SecretsView";

type WorkerApi = {
  processApk(apkBytes: Uint8Array): Promise<ProcessApkResult>;
};

// Singleton worker — lives outside the component to survive re-renders.
const workerApi = Comlink.wrap<WorkerApi>(
  new Worker(new URL("./workers/unzip.worker.ts", import.meta.url), { type: "module" }),
);

type Status = "idle" | "working" | "done" | "error";

// ── Risk banner ───────────────────────────────────────────────────────────────

const RISK_COLOR: Record<OverallRisk, string> = {
  CRITICAL: "#e05252",
  HIGH:     "#f5a623",
  MEDIUM:   "#e8c840",
  LOW:      "#4caf50",
  NONE:     "#4caf50",
};
const RISK_BG: Record<OverallRisk, string> = {
  CRITICAL: "rgba(224,82,82,0.09)",
  HIGH:     "rgba(245,166,35,0.09)",
  MEDIUM:   "rgba(232,200,64,0.09)",
  LOW:      "rgba(76,175,80,0.09)",
  NONE:     "rgba(76,175,80,0.09)",
};
const RISK_LABEL: Record<OverallRisk, string> = {
  CRITICAL: "Critical Risk",
  HIGH:     "High Risk",
  MEDIUM:   "Moderate Risk",
  LOW:      "Low Risk",
  NONE:     "No Issues Found",
};
const RISK_DESC: Record<OverallRisk, string> = {
  CRITICAL: "Critical vulnerabilities detected — do not distribute without remediation",
  HIGH:     "High-risk findings present — review and fix before release",
  MEDIUM:   "Moderate risks detected — assess impact and apply fixes",
  LOW:      "Minor findings — review against your threat model",
  NONE:     "No significant security issues detected in this APK",
};

function RiskBanner({ report }: { report: FullReport }) {
  const risk  = report.summary.overallRisk;
  const color = RISK_COLOR[risk];
  const { permissions: p, secrets: s } = report.summary;
  const permTotal = p.CRITICAL + p.HIGH + p.MEDIUM + p.LOW;

  return (
    <div
      style={{
        marginTop:    "1.5rem",
        padding:      "1rem 1.25rem",
        borderRadius: 10,
        background:   RISK_BG[risk],
        border:       `1px solid ${color}33`,
        borderLeft:   `4px solid ${color}`,
      }}
    >
      <div style={{ display: "flex", alignItems: "baseline", gap: 10, flexWrap: "wrap" }}>
        <span
          style={{
            fontSize:      "1rem",
            fontWeight:    800,
            color,
            letterSpacing: "0.04em",
            textTransform: "uppercase",
          }}
        >
          {RISK_LABEL[risk]}
        </span>
        <span style={{ color: "#e0e0e0", fontSize: "0.9rem", fontWeight: 500 }}>
          {report.meta.packageName}
        </span>
        <span style={{ color: "#555", fontSize: "0.78rem", marginLeft: "auto" }}>
          {report.meta.generatedAt.slice(0, 10)}
        </span>
      </div>
      <p style={{ margin: "0.4rem 0 0", color: "#aaa", fontSize: "0.8rem", lineHeight: 1.5 }}>
        {RISK_DESC[risk]}
        {(permTotal > 0 || s.total > 0) && (
          <>
            {" — "}
            {permTotal > 0 && (
              <span>
                <span style={{ color: "#e0e0e0" }}>{permTotal}</span>
                {" permission "}
                {permTotal === 1 ? "issue" : "issues"}
              </span>
            )}
            {permTotal > 0 && s.total > 0 && <span style={{ color: "#555" }}> · </span>}
            {s.total > 0 && (
              <span>
                <span style={{ color: "#e0e0e0" }}>{s.total}</span>
                {" secret "}
                {s.total === 1 ? "finding" : "findings"}
              </span>
            )}
          </>
        )}
      </p>
    </div>
  );
}

// ── Main app ─────────────────────────────────────────────────────────────────

export default function App() {
  const [status,  setStatus]  = useState<Status>("idle");
  const [report,  setReport]  = useState<FullReport | null>(null);
  const [errMsg,  setErrMsg]  = useState<string | null>(null);
  const [stepMsg, setStepMsg] = useState<string>("");

  // Resets every stateful slice back to the initial empty state.
  const reset = useCallback(() => {
    setStatus("idle");
    setReport(null);
    setErrMsg(null);
    setStepMsg("");
  }, []);

  const handleFile = useCallback(async (file: File) => {
    setReport(null);
    setErrMsg(null);
    setStatus("working");

    try {
      // Step 1 — worker: unzip APK, parse all DEX string pools, scan for secrets
      setStepMsg("Unzipping APK and scanning DEX files…");
      const apkBytes = new Uint8Array(await file.arrayBuffer());
      const { manifest, secrets, dexStats } = await workerApi.processApk(
        // Zero-copy transfer — the main thread's buffer is neutered after this call
        Comlink.transfer(apkBytes, [apkBytes.buffer]),
      );

      // Step 2 — main thread: parse Android Binary XML
      setStepMsg("Parsing AndroidManifest.xml…");
      const xmlString = parseAxml(manifest);

      // Step 3 — main thread: permissions & manifest analysis (needs DOMParser)
      setStepMsg("Analysing permissions and manifest…");
      const permReport = analyzePermissions(xmlString);

      setReport(buildFullReport(permReport, secrets, dexStats));
      setStatus("done");
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : String(err));
      setStatus("error");
    }
  }, []);

  const busy = status === "working";

  return (
    <main
      style={{
        minHeight:     "100vh",
        display:       "flex",
        flexDirection: "column",
        alignItems:    "center",
        padding:       "2.5rem 1rem 5rem",
        background:    "#0d0d0d",
        color:         "#e0e0e0",
        fontFamily:    "sans-serif",
      }}
    >
      {/* ── Page header ── */}
      <header style={{ textAlign: "center", marginBottom: "2rem" }}>
        <h1
          style={{
            margin:        "0 0 0.3rem",
            fontSize:      "1.6rem",
            letterSpacing: "-0.01em",
            color:         "#ffffff",
          }}
        >
          APK Security Audit Studio
        </h1>
        <p style={{ margin: 0, color: "#888", fontSize: "0.85rem" }}>
          Client-side Android security analysis — nothing leaves your browser
        </p>
      </header>

      <div style={{ width: "100%", maxWidth: 680 }}>

        {/* ── Dropzone (hidden once results are shown) ── */}
        {status !== "done" && (
          <Dropzone onFile={handleFile} disabled={busy} />
        )}

        {/* ── Progress ── */}
        {busy && (
          <div
            style={{
              marginTop:  "1rem",
              display:    "flex",
              alignItems: "center",
              gap:        10,
              color:      "#888",
              fontSize:   "0.85rem",
            }}
          >
            <Spinner />
            {stepMsg}
          </div>
        )}

        {/* ── Error ── */}
        {status === "error" && (
          <div
            role="alert"
            style={{
              marginTop:    "1rem",
              padding:      "0.85rem 1rem",
              borderRadius: 8,
              background:   "rgba(224,82,82,0.1)",
              border:       "1px solid #e0525244",
              color:        "#e05252",
              fontSize:     "0.85rem",
            }}
          >
            <strong>Error:</strong> {errMsg}
            <button
              onClick={reset}
              style={{
                display:      "block",
                marginTop:    "0.6rem",
                background:   "none",
                border:       "1px solid #e0525266",
                borderRadius: 6,
                color:        "#e05252",
                cursor:       "pointer",
                fontSize:     "0.8rem",
                padding:      "4px 12px",
              }}
            >
              Try another file
            </button>
          </div>
        )}

        {/* ── Results ── */}
        {status === "done" && report && (
          <>
            {/* Overall risk banner */}
            <RiskBanner report={report} />

            {/* DEX stats */}
            {report.meta.dexFiles.length > 0 && (
              <div
                style={{
                  marginTop:    "0.75rem",
                  padding:      "0.55rem 1rem",
                  borderRadius: 8,
                  background:   "#161616",
                  border:       "1px solid #2a2a2a",
                  fontSize:     "0.76rem",
                  color:        "#aaa",
                  display:      "flex",
                  gap:          "1.25rem",
                  flexWrap:     "wrap",
                }}
              >
                {report.meta.dexFiles.map((d) => (
                  <span key={d.name}>
                    <span style={{ color: "#e0e0e0" }}>{d.name}</span>
                    <span style={{ color: "#444", margin: "0 4px" }}>—</span>
                    {d.stringCount.toLocaleString()} strings
                  </span>
                ))}
              </div>
            )}

            {/* Permissions + manifest report */}
            <ReportView report={report.permissions} />

            {/* Secrets report */}
            <SecretsView findings={report.secrets} />

            {/* Action bar */}
            <div
              style={{
                display:        "flex",
                gap:            8,
                justifyContent: "center",
                marginTop:      "2rem",
                flexWrap:       "wrap",
              }}
            >
              <ActionButton
                onClick={() => downloadReport(report)}
                variant="primary"
              >
                Download JSON Report
              </ActionButton>
              <ActionButton onClick={reset} variant="secondary">
                Scan another file
              </ActionButton>
            </div>
          </>
        )}
      </div>
    </main>
  );
}

// ── Small shared primitives ───────────────────────────────────────────────────

function ActionButton({
  children,
  onClick,
  variant,
}: {
  children: React.ReactNode;
  onClick: () => void;
  variant: "primary" | "secondary";
}) {
  const isPrimary = variant === "primary";
  return (
    <button
      onClick={onClick}
      style={{
        padding:       "0.5rem 1.4rem",
        borderRadius:  8,
        border:        isPrimary ? "1px solid #4f8ef766" : "1px solid #333",
        background:    isPrimary ? "rgba(79,142,247,0.12)" : "#1a1a1a",
        color:         isPrimary ? "#6fa8f7" : "#aaa",
        cursor:        "pointer",
        fontSize:      "0.83rem",
        letterSpacing: "0.02em",
        fontFamily:    "sans-serif",
      }}
    >
      {children}
    </button>
  );
}

function Spinner() {
  return (
    <svg
      width="16"
      height="16"
      viewBox="0 0 16 16"
      fill="none"
      style={{ animation: "spin 0.8s linear infinite", flexShrink: 0 }}
    >
      <style>{`@keyframes spin { to { transform: rotate(360deg); } }`}</style>
      <circle cx="8" cy="8" r="6" stroke="#333" strokeWidth="2" />
      <path d="M8 2a6 6 0 0 1 6 6" stroke="#4f8ef7" strokeWidth="2" strokeLinecap="round" />
    </svg>
  );
}
