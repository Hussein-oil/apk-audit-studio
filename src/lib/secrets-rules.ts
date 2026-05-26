// Secrets detection: regex patterns + Shannon entropy analysis.
// Designed to be imported from both the main thread and Web Workers.

export interface SecretFinding {
  type:       string;    // human-readable rule name
  label:      string;    // display label
  value:      string;    // matched string (may be the full input or a sub-match)
  confidence: number;    // 0-100
  source:     string;    // DEX filename(s), comma-joined when deduplicated
  entropy?:   number;    // bits/char — only present for entropy-based findings
}

// ── Regex rules ───────────────────────────────────────────────────────────────

interface Rule {
  type:       string;
  label:      string;
  pattern:    RegExp;
  confidence: number;
}

const RULES: Rule[] = [
  {
    type: "PRIVATE_KEY",
    label: "Private Key Header",
    pattern: /-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----/,
    confidence: 95,
  },
  {
    type: "AWS_ACCESS_KEY",
    label: "AWS Access Key ID",
    // AWS access key IDs: AKIA / ABIA / ACCA / AROA / AIPA / ANPA / ANVA / ASIA
    pattern: /(?:AKIA|ABIA|ACCA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}/,
    confidence: 93,
  },
  {
    type: "GITHUB_TOKEN",
    label: "GitHub Token",
    pattern: /gh[pousr]_[A-Za-z0-9_]{36,255}/,
    confidence: 92,
  },
  {
    type: "STRIPE_LIVE_KEY",
    label: "Stripe Live Secret Key",
    pattern: /sk_live_[0-9A-Za-z]{24,}/,
    confidence: 92,
  },
  {
    type: "GOOGLE_API_KEY",
    label: "Google / GCP API Key",
    pattern: /AIza[0-9A-Za-z\-_]{35}/,
    confidence: 88,
  },
  {
    type: "SLACK_TOKEN",
    label: "Slack Token",
    pattern: /xox[baprs]-[0-9A-Za-z\-]{10,48}/,
    confidence: 87,
  },
  {
    type: "FIREBASE_URL",
    label: "Firebase Realtime DB URL",
    pattern: /https:\/\/[a-zA-Z0-9\-]+\.firebaseio\.com(?:\/[^\s"'<>]*)?/,
    confidence: 78,
  },
  {
    type: "JWT",
    label: "JSON Web Token",
    // Header + payload + optional signature — all base64url segments
    pattern: /ey[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*/,
    confidence: 78,
  },
  {
    type: "STRIPE_TEST_KEY",
    label: "Stripe Test Secret Key",
    pattern: /sk_test_[0-9A-Za-z]{24,}/,
    confidence: 72,
  },
  {
    type: "CLEARTEXT_URL",
    label: "Cleartext HTTP Endpoint",
    // Exclude localhost / 127.x — those are expected in dev builds
    pattern: /http:\/\/(?!(?:localhost|127\.0\.0\.1))[a-zA-Z0-9][a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}/,
    confidence: 55,
  },
  {
    type: "STAGING_URL",
    label: "Staging / Test URL",
    pattern: /https?:\/\/[a-zA-Z0-9.\-]*(?:test|staging|stage|dev|internal|corp|local)[a-zA-Z0-9.\-]*\.[a-zA-Z]{2,}/i,
    confidence: 50,
  },
  {
    type: "IP_ADDRESS",
    label: "Hardcoded Public IP",
    // Full IPv4 address; filtered below to exclude private / loopback ranges
    pattern: /\b(?:(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]\d|\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]\d|\d)\b/,
    confidence: 45,
  },
];

// ── String pre-filter ─────────────────────────────────────────────────────────

/**
 * Return true for strings worth scanning.  Filters out DEX internal noise:
 * type descriptors, method signatures, common package prefixes, etc.
 */
function isInteresting(s: string): boolean {
  if (s.length < 6) return false;

  const c0 = s.charCodeAt(0);

  // Type descriptor: Lcom/example/Foo;
  if (c0 === 76 /* L */ && s.includes("/") && s.endsWith(";")) return false;

  // Array descriptors: [B [C [I [Ljava/lang/String;
  if (c0 === 91 /* [ */) return false;

  // Method signatures start with '('
  if (c0 === 40 /* ( */) return false;

  // Pure integer / float literals
  if (/^-?\d+(?:\.\d+)?$/.test(s)) return false;

  // Common Android/Java package roots — not secrets
  if (
    s.startsWith("android.") ||
    s.startsWith("java.") ||
    s.startsWith("javax.") ||
    s.startsWith("dalvik.") ||
    s.startsWith("libcore.") ||
    s.startsWith("com.android.") ||
    s.startsWith("org.w3c.") ||
    s.startsWith("org.xmlpull.") ||
    s.startsWith("sun.")
  ) return false;

  // Android resource references @0x7f040001
  if (c0 === 64 /* @ */ && /^@0x[0-9a-f]{8}$/i.test(s)) return false;

  // Whitespace-only
  if (/^\s+$/.test(s)) return false;

  return true;
}

// ── Entropy helpers ───────────────────────────────────────────────────────────

/** Shannon entropy in bits per character. */
export function shannonEntropy(s: string): number {
  if (s.length === 0) return 0;
  const freq = new Map<string, number>();
  for (const c of s) freq.set(c, (freq.get(c) ?? 0) + 1);
  let h = 0;
  for (const count of freq.values()) {
    const p = count / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

const RE_BASE64 = /^[A-Za-z0-9+/=_\-]+$/;
const RE_HEX    = /^[0-9a-fA-F]+$/;

// ── IP helper ────────────────────────────────────────────────────────────────

function isPrivateOrUnroutableIp(ip: string): boolean {
  const [a, b] = ip.split(".").map(Number);
  return (
    a === 0   ||                        // 0.x.x.x
    a === 127 ||                        // loopback
    a === 10  ||                        // RFC 1918
    (a === 172 && b >= 16 && b <= 31) || // RFC 1918
    (a === 192 && b === 168) ||         // RFC 1918
    (a === 169 && b === 254) ||         // link-local
    a >= 224                            // multicast / reserved
  );
}

// ── Main scanner ──────────────────────────────────────────────────────────────

/**
 * Scan a string pool extracted from a DEX file and return secret findings.
 *
 * @param strings  Strings from parseDex()
 * @param source   Filename label (e.g. "classes.dex")
 */
export function scanStrings(strings: string[], source: string): SecretFinding[] {
  // Deduplicate by type+value within this scan pass
  const seen  = new Set<string>();
  const out: SecretFinding[] = [];

  for (const s of strings) {
    if (!isInteresting(s)) continue;

    let matchedByRule = false;

    for (const rule of RULES) {
      const m = rule.pattern.exec(s);
      if (!m) continue;

      const value = m[0];

      // Extra filter for IP_ADDRESS: skip private/loopback ranges
      if (rule.type === "IP_ADDRESS" && isPrivateOrUnroutableIp(value)) continue;

      const key = `${rule.type}:${value}`;
      if (seen.has(key)) { matchedByRule = true; continue; }
      seen.add(key);
      matchedByRule = true;

      out.push({ type: rule.type, label: rule.label, value, confidence: rule.confidence, source });
    }

    // Entropy-based detection — only for strings that didn't match a named rule
    if (!matchedByRule) {
      if (s.length >= 20 && RE_BASE64.test(s)) {
        const h = shannonEntropy(s);
        if (h > 4.5) {
          // Scale: 4.5 → ~25, 5.5 → ~65, 6.0 → ~85
          const conf = Math.min(85, Math.round(25 + (h - 4.5) * 60 / 1.5));
          const key  = `HIGH_ENTROPY_BASE64:${s}`;
          if (!seen.has(key)) {
            seen.add(key);
            out.push({
              type:       "HIGH_ENTROPY_BASE64",
              label:      "High-Entropy Base64 String",
              value:      s,
              confidence: conf,
              source,
              entropy:    Math.round(h * 100) / 100,
            });
          }
        }
      } else if (s.length >= 32 && RE_HEX.test(s)) {
        const h = shannonEntropy(s);
        if (h > 3.0) {
          // Scale: 3.0 → ~20, 3.7 → ~55, 4.0 → ~75
          const conf = Math.min(75, Math.round(20 + (h - 3.0) * 55 / 1.0));
          const key  = `HIGH_ENTROPY_HEX:${s}`;
          if (!seen.has(key)) {
            seen.add(key);
            out.push({
              type:       "HIGH_ENTROPY_HEX",
              label:      "High-Entropy Hex String",
              value:      s,
              confidence: conf,
              source,
              entropy:    Math.round(h * 100) / 100,
            });
          }
        }
      }
    }
  }

  return out.sort((a, b) => b.confidence - a.confidence);
}

/**
 * Merge findings from multiple DEX files, collapsing duplicate type+value pairs
 * and joining their source labels.
 */
export function mergeFindings(allFindings: SecretFinding[]): SecretFinding[] {
  const map = new Map<string, SecretFinding>();

  for (const f of allFindings) {
    const key = `${f.type}:${f.value}`;
    const existing = map.get(key);
    if (!existing) {
      map.set(key, { ...f });
    } else {
      if (!existing.source.split(", ").includes(f.source)) {
        existing.source += `, ${f.source}`;
      }
      if (f.confidence > existing.confidence) existing.confidence = f.confidence;
    }
  }

  return Array.from(map.values()).sort((a, b) => b.confidence - a.confidence);
}
