import { useState } from "react";
import type { SecretFinding } from "../lib/secrets-rules";

const DISPLAY_LIMIT = 100; // guard against rendering thousands of rows

function confidenceColor(score: number): string {
  if (score > 80) return "#e05252";
  if (score > 50) return "#f5a623";
  if (score > 20) return "#e8c840";
  return "#888";
}

function confidenceBg(score: number): string {
  if (score > 80) return "rgba(224,82,82,0.10)";
  if (score > 50) return "rgba(245,166,35,0.10)";
  if (score > 20) return "rgba(232,200,64,0.10)";
  return "rgba(136,136,136,0.08)";
}

function truncate(s: string, max = 80): string {
  return s.length > max ? s.slice(0, max) + "…" : s;
}

function TypeTag({ label, score }: { label: string; score: number }) {
  const color = confidenceColor(score);
  return (
    <span
      style={{
        display:       "inline-block",
        padding:       "2px 7px",
        borderRadius:  4,
        fontSize:      "0.68rem",
        fontWeight:    700,
        letterSpacing: "0.04em",
        color,
        background:    `${color}22`,
        border:        `1px solid ${color}44`,
        whiteSpace:    "nowrap",
        flexShrink:    0,
      }}
    >
      {label}
    </span>
  );
}

function ConfidencePill({ score }: { score: number }) {
  const color = confidenceColor(score);
  return (
    <span
      title={`Confidence: ${score}/100`}
      style={{
        display:       "inline-block",
        padding:       "2px 8px",
        borderRadius:  20,
        fontSize:      "0.72rem",
        fontWeight:    700,
        color,
        background:    `${color}18`,
        border:        `1px solid ${color}44`,
        whiteSpace:    "nowrap",
        flexShrink:    0,
      }}
    >
      {score}%
    </span>
  );
}

function FindingRow({ f }: { f: SecretFinding }) {
  const [expanded, setExpanded] = useState(false);
  const isLong = f.value.length > 80;

  return (
    <div
      style={{
        padding:      "10px 12px",
        borderRadius: 6,
        background:   confidenceBg(f.confidence),
        borderLeft:   `3px solid ${confidenceColor(f.confidence)}`,
        display:      "flex",
        flexDirection: "column",
        gap:          6,
      }}
    >
      {/* Top row: type tag + confidence + source */}
      <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
        <TypeTag label={f.label} score={f.confidence} />
        <ConfidencePill score={f.confidence} />
        <span style={{ color: "#aaa", fontSize: "0.72rem", marginLeft: "auto" }}>
          {f.source}
        </span>
        {f.entropy !== undefined && (
          <span style={{ color: "#aaa", fontSize: "0.72rem" }}>
            H&nbsp;=&nbsp;{f.entropy.toFixed(2)}
          </span>
        )}
      </div>

      {/* Value row */}
      <div style={{ display: "flex", alignItems: "flex-start", gap: 6 }}>
        <code
          style={{
            fontSize:    "0.78rem",
            color:       "#c8c8c8",
            wordBreak:   "break-all",
            background:  "transparent",
            padding:     0,
            fontFamily:  "ui-monospace, Consolas, monospace",
            flexGrow:    1,
          }}
        >
          {expanded || !isLong ? f.value : truncate(f.value)}
        </code>
        {isLong && (
          <button
            onClick={() => setExpanded((v) => !v)}
            style={{
              background:  "none",
              border:      "none",
              color:       "#888",
              cursor:      "pointer",
              fontSize:    "0.72rem",
              padding:     "0 4px",
              flexShrink:  0,
              whiteSpace:  "nowrap",
            }}
          >
            {expanded ? "collapse" : "expand"}
          </button>
        )}
      </div>
    </div>
  );
}

export interface SecretsViewProps {
  findings: SecretFinding[];
}

export function SecretsView({ findings }: SecretsViewProps) {
  if (findings.length === 0) return null;

  const high   = findings.filter((f) => f.confidence > 80).length;
  const medium = findings.filter((f) => f.confidence > 50 && f.confidence <= 80).length;
  const low    = findings.filter((f) => f.confidence <= 50).length;

  const visible = findings.slice(0, DISPLAY_LIMIT);
  const overflow = findings.length - DISPLAY_LIMIT;

  return (
    <div
      style={{
        marginTop:    "1.5rem",
        background:   "#111",
        border:       "1px solid #2a2a2a",
        borderRadius: 12,
        padding:      "1.25rem 1.5rem",
        fontFamily:   "sans-serif",
        color:        "#e0e0e0",
      }}
    >
      {/* Header */}
      <div
        style={{
          display:        "flex",
          alignItems:     "center",
          gap:            12,
          marginBottom:   "1.1rem",
          paddingBottom:  "1rem",
          borderBottom:   "1px solid #222",
          flexWrap:       "wrap",
        }}
      >
        <h2 style={{ margin: 0, fontSize: "1rem", fontWeight: 600, color: "#f0f0f0" }}>
          Secrets &amp; Sensitive Strings
        </h2>
        <div style={{ display: "flex", gap: 6, marginLeft: "auto", flexWrap: "wrap" }}>
          {high > 0 && (
            <span style={{ fontSize: "0.78rem", color: "#e05252" }}>
              {high} high
            </span>
          )}
          {medium > 0 && (
            <span style={{ fontSize: "0.78rem", color: "#f5a623" }}>
              · {medium} medium
            </span>
          )}
          {low > 0 && (
            <span style={{ fontSize: "0.78rem", color: "#e8c840" }}>
              · {low} low
            </span>
          )}
        </div>
      </div>

      {/* Findings */}
      <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
        {visible.map((f, i) => (
          <FindingRow key={`${f.type}-${i}`} f={f} />
        ))}
      </div>

      {overflow > 0 && (
        <p style={{ margin: "0.75rem 0 0", color: "#888", fontSize: "0.78rem", textAlign: "center" }}>
          {overflow} additional finding{overflow === 1 ? "" : "s"} omitted — download the JSON report to see all.
        </p>
      )}
    </div>
  );
}
