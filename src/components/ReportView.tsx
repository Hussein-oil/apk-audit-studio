import type { PermissionsReport, RiskLevel } from "../lib/permissions";

const RISK_COLOR: Record<RiskLevel, string> = {
  CRITICAL: "#e05252",
  HIGH:     "#f5a623",
  MEDIUM:   "#e8c840",
  LOW:      "#4caf50",
};

const RISK_BG: Record<RiskLevel, string> = {
  CRITICAL: "rgba(224,82,82,0.12)",
  HIGH:     "rgba(245,166,35,0.12)",
  MEDIUM:   "rgba(232,200,64,0.12)",
  LOW:      "rgba(76,175,80,0.12)",
};

function Badge({ level }: { level: RiskLevel }) {
  return (
    <span
      style={{
        display: "inline-block",
        padding: "2px 8px",
        borderRadius: 4,
        fontSize: "0.7rem",
        fontWeight: 700,
        letterSpacing: "0.05em",
        color: RISK_COLOR[level],
        background: RISK_BG[level],
        border: `1px solid ${RISK_COLOR[level]}44`,
        flexShrink: 0,
      }}
    >
      {level}
    </span>
  );
}

function Row({
  left,
  right,
  risk,
  sub,
}: {
  left: string;
  right?: string;
  risk: RiskLevel;
  sub: string;
}) {
  return (
    <div
      style={{
        display: "flex",
        flexDirection: "column",
        gap: 4,
        padding: "10px 12px",
        borderRadius: 6,
        background: RISK_BG[risk],
        borderLeft: `3px solid ${RISK_COLOR[risk]}`,
      }}
    >
      <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
        <Badge level={risk} />
        <code style={{ color: "#e0e0e0", fontSize: "0.85rem", wordBreak: "break-all", background: "transparent", padding: 0 }}>
          {left}
        </code>
        {right && (
          <span style={{ color: "#aaa", fontSize: "0.8rem", marginLeft: "auto" }}>{right}</span>
        )}
      </div>
      <p style={{ margin: 0, color: "#aaa", fontSize: "0.78rem", paddingLeft: 2 }}>{sub}</p>
    </div>
  );
}

function Section({ title, count, children }: { title: string; count: number; children: React.ReactNode }) {
  if (count === 0) return null;
  return (
    <section style={{ marginBottom: "1.5rem" }}>
      <h3
        style={{
          margin: "0 0 0.6rem",
          fontSize: "0.85rem",
          fontWeight: 600,
          letterSpacing: "0.08em",
          textTransform: "uppercase",
          color: "#aaa",
        }}
      >
        {title} <span style={{ color: "#888" }}>({count})</span>
      </h3>
      <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>{children}</div>
    </section>
  );
}

export function ReportView({ report }: { report: PermissionsReport }) {
  const { summary } = report;
  const totalIssues = summary.CRITICAL + summary.HIGH + summary.MEDIUM + summary.LOW;

  return (
    <div
      style={{
        marginTop: "1.5rem",
        background: "#111",
        border: "1px solid #2a2a2a",
        borderRadius: 12,
        padding: "1.25rem 1.5rem",
        fontFamily: "sans-serif",
        color: "#e0e0e0",
      }}
    >
      {/* Header */}
      <div style={{ marginBottom: "1.25rem" }}>
        <h2 style={{ margin: "0 0 0.2rem", fontSize: "1.1rem", color: "#f0f0f0" }}>
          {report.packageName}
        </h2>
        {report.targetSdkVersion && (
          <p style={{ margin: 0, color: "#aaa", fontSize: "0.8rem" }}>
            targetSdk {report.targetSdkVersion}
          </p>
        )}
      </div>

      {/* Summary chips */}
      <div
        style={{
          display: "flex",
          gap: 8,
          flexWrap: "wrap",
          marginBottom: "1.5rem",
          paddingBottom: "1.25rem",
          borderBottom: "1px solid #222",
        }}
      >
        {(["CRITICAL", "HIGH", "MEDIUM", "LOW"] as RiskLevel[]).map((level) => (
          <div
            key={level}
            style={{
              padding: "6px 14px",
              borderRadius: 8,
              background: RISK_BG[level],
              border: `1px solid ${RISK_COLOR[level]}55`,
              textAlign: "center",
              minWidth: 72,
            }}
          >
            <div style={{ fontSize: "1.4rem", fontWeight: 700, color: RISK_COLOR[level] }}>
              {summary[level]}
            </div>
            <div style={{ fontSize: "0.65rem", color: RISK_COLOR[level], letterSpacing: "0.06em" }}>
              {level}
            </div>
          </div>
        ))}
        <div
          style={{
            padding: "6px 14px",
            borderRadius: 8,
            background: "#1a1a1a",
            border: "1px solid #333",
            textAlign: "center",
            minWidth: 72,
          }}
        >
          <div style={{ fontSize: "1.4rem", fontWeight: 700, color: "#aaa" }}>{totalIssues}</div>
          <div style={{ fontSize: "0.65rem", color: "#888", letterSpacing: "0.06em" }}>TOTAL</div>
        </div>
      </div>

      {/* Dangerous settings */}
      <Section title="Dangerous Settings" count={report.dangerousSettings.length}>
        {report.dangerousSettings.map((s, i) => (
          <Row
            key={i}
            risk={s.risk}
            left={s.attribute}
            right={`= ${s.value}`}
            sub={s.description}
          />
        ))}
      </Section>

      {/* Exported components */}
      <Section title="Unprotected Exported Components" count={report.exportedComponents.length}>
        {report.exportedComponents.map((c, i) => (
          <Row
            key={i}
            risk={c.risk}
            left={c.name}
            right={c.componentType}
            sub={c.reason}
          />
        ))}
      </Section>

      {/* Permissions */}
      <Section title="Requested Permissions" count={report.permissions.length}>
        {report.permissions.map((p, i) => (
          <Row
            key={i}
            risk={p.risk}
            left={p.shortName}
            sub={p.description}
          />
        ))}
      </Section>

      {report.permissions.length === 0 &&
        report.dangerousSettings.length === 0 &&
        report.exportedComponents.length === 0 && (
          <p style={{ color: "#4caf50", textAlign: "center" }}>No issues detected.</p>
        )}
    </div>
  );
}
