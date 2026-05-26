# APK Security Audit Studio

A **fully client-side** Android APK security analysis tool. Drop an APK, get a structured report. Nothing is uploaded anywhere — all analysis runs locally in your browser.

---

## What it does

| Feature | Detail |
|---|---|
| **Permissions analysis** | Classifies every `<uses-permission>` as CRITICAL / HIGH / MEDIUM / LOW against a catalogue of 60+ known permissions, with heuristic fallback for custom ones |
| **Manifest hardening** | Flags `android:debuggable="true"`, `android:allowBackup` (default-true on API < 31), `android:usesCleartextTraffic`, and `cleartextTrafficPermitted` in embedded network-security config |
| **Exported component scan** | Detects activities, services, receivers, and providers that are exported (or implicitly exported via intent-filter) without an `android:permission` guard |
| **DEX string extraction** | Reads the full string pool from every `classes*.dex` file by parsing the DEX binary format — magic validation, header parsing, ULEB128-prefixed MUTF-8 strings |
| **Secrets detection** | 12 named regex rules (AWS keys, Google API keys, Firebase URLs, JWTs, Slack / GitHub / Stripe tokens, cleartext HTTP, staging URLs, hardcoded IPs) plus Shannon-entropy thresholds for unlabelled high-entropy base64 and hex strings |
| **Overall risk rating** | Single CRITICAL / HIGH / MEDIUM / LOW / NONE verdict derived from the highest-severity finding across all checks |
| **JSON export** | Full structured report downloaded as `apk-audit-<package>-<date>.json` |

---

## What it does NOT do

- **Dynamic analysis** — the APK is never executed; no runtime behaviour is observed
- **Obfuscation bypass** — strings hidden by ProGuard, R8, or custom encoding will not be detected; only raw DEX string-pool entries are scanned
- **Network traffic inspection** — no MITM proxy, no traffic capture
- **CVE / NVD cross-referencing** — findings are not matched against public vulnerability databases
- **Bytecode / control-flow analysis** — no call-graph, data-flow, or taint analysis; only raw strings are examined
- **Resource file scanning** — only `AndroidManifest.xml` and `classes*.dex` are analysed; XML layouts, assets, and `res/` files are not inspected
- **Multi-APK / AAB support** — Android App Bundles (`.aab`) are not supported
- **False-positive elimination** — entropy thresholds will flag base64-encoded drawables, protobuf blobs, and other non-secret binary data; every finding requires human review

---

## How to run locally

**Requirements:** Node.js 18+, npm 9+

```bash
git clone <repo-url>
cd apk-audit-studio
npm install
npm run dev
```

Open `http://localhost:5173` and drop any `.apk` file onto the dropzone. Analysis starts automatically — no button clicks needed.

**Production build:**

```bash
npm run build     # outputs to dist/
npm run preview   # serves dist/ locally for a final smoke-test
```

---

## Architecture

All analysis runs in the browser — no server, no cloud, no uploads.

```
Drop APK
   │
   ▼
Web Worker (unzip.worker.ts)           ← off the main thread, zero UI blocking
   ├─ fflate.unzipSync()              decompress ZIP (APK format)
   ├─ parseDex()                      extract string pool from each classes*.dex
   └─ scanStrings() + mergeFindings() apply regex rules + entropy analysis
   │
   └─► { manifest: Uint8Array, secrets[], dexStats[] }
          │
          ▼
   Main thread
   ├─ parseAxml()                     decode Android Binary XML → readable XML
   ├─ analyzePermissions()            DOMParser query on manifest XML
   └─ buildFullReport()               combine all results + compute overallRisk
          │
          ▼
   React UI  →  RiskBanner + ReportView + SecretsView
          │
          └─► downloadReport()        Blob + <a download> → JSON file
```

| Layer | Technology | Reason |
|---|---|---|
| UI | React 19 + Vite 8 | Fast HMR, native module workers, minimal config |
| Worker transport | Comlink | Typed async RPC over `postMessage`; APK buffer zero-copy transferred |
| Decompression | fflate | Pure-JS DEFLATE; runs in worker without WASM |
| AXML parser | Hand-written TypeScript | No dependencies; handles UTF-8 and UTF-16LE string pools |
| Permissions DB | Static catalogue in TypeScript | No network request at analysis time |
| Secrets rules | Regex + Shannon entropy | Deterministic, auditable, no ML model required |

---

## Interpreting results

### Risk levels

| Level | Triggered by |
|---|---|
| **CRITICAL** | Debuggable flag · exposed content providers · permissions granting mic/camera/SMS/contacts/call-log access · secrets with >80% confidence |
| **HIGH** | Backup allowed · cleartext traffic · INTERNET + other sensitive permissions · exported services/receivers · secrets with 51–80% confidence |
| **MEDIUM** | Moderate permissions · implicit component export · low-confidence entropy findings |
| **LOW** | Informational findings with low security impact |

### Secrets confidence

| Score | Meaning |
|---|---|
| >80% | Strong pattern match (e.g. `AKIA…` AWS key, `AIza…` Google key) — likely a real secret |
| 51–80% | Moderate confidence — inspect the value manually |
| ≤50% | Low confidence — probable false positive (encoded asset, hash, version string) |

Entropy-based findings (`HIGH_ENTROPY_BASE64`, `HIGH_ENTROPY_HEX`) are inherently noisy.  
Always verify the raw value in context before treating it as a confirmed secret.

---

## Known limitations

- APKs larger than ~200 MB may cause memory pressure in the browser tab
- DEX files with format version > `039` are not header-validated (string-pool parsing still works)
- MUTF-8 strings containing embedded null codepoints are truncated at the null byte
- The tool has not been hardened against adversarially crafted ZIP or DEX structures — do not use in a security-sensitive browsing session with untrusted files
