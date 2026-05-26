import { expose } from "comlink";
import { unzipSync } from "fflate";
import { parseDex } from "../lib/dex-parser";
import { scanStrings, mergeFindings } from "../lib/secrets-rules";
import type { SecretFinding } from "../lib/secrets-rules";
import type { DexStat } from "../lib/report";

export interface ProcessApkResult {
  manifest:  Uint8Array;
  secrets:   SecretFinding[];
  dexStats:  DexStat[];
}

const api = {
  /**
   * Single-pass APK analysis:
   *   1. Unzip the APK (ZIP format)
   *   2. Return the raw AndroidManifest.xml bytes (AXML)
   *   3. Extract every classes*.dex file
   *   4. Parse each DEX string pool and scan for secrets
   *   5. Merge findings across DEX files and return with stats
   *
   * The APK buffer is accepted as a transfer so it is zero-copied into the
   * worker and the main thread's ArrayBuffer is immediately neutered.
   */
  processApk(apkBytes: Uint8Array): ProcessApkResult {
    const files = unzipSync(apkBytes);

    // ── Manifest ──────────────────────────────────────────────────────────
    const manifest = files["AndroidManifest.xml"];
    if (!manifest) {
      throw new Error("AndroidManifest.xml not found — is this a valid Android package?");
    }

    // ── DEX files ─────────────────────────────────────────────────────────
    const dexNames = Object.keys(files)
      .filter((n) => /^classes\d*\.dex$/.test(n))
      .sort(); // classes.dex, classes2.dex, classes3.dex …

    const allFindings: SecretFinding[] = [];
    const dexStats:    DexStat[]       = [];

    for (const name of dexNames) {
      try {
        const { strings, stringCount } = parseDex(files[name]);
        const findings = scanStrings(strings, name);
        allFindings.push(...findings);
        dexStats.push({ name, stringCount });
      } catch {
        // Skip malformed or unsupported DEX files; record what we can
        dexStats.push({ name, stringCount: 0 });
      }
    }

    const secrets = mergeFindings(allFindings);

    return { manifest, secrets, dexStats };
  },
};

expose(api);
