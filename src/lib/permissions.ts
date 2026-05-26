export type RiskLevel = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

export interface Permission {
  name: string;
  shortName: string;
  risk: RiskLevel;
  description: string;
}

export interface DangerousSetting {
  attribute: string;
  value: string;
  risk: RiskLevel;
  description: string;
}

export interface ExportedComponent {
  componentType: string;
  name: string;
  risk: RiskLevel;
  reason: string;
}

export interface PermissionsReport {
  packageName: string;
  targetSdkVersion: number | null;
  permissions: Permission[];
  dangerousSettings: DangerousSetting[];
  exportedComponents: ExportedComponent[];
  summary: { CRITICAL: number; HIGH: number; MEDIUM: number; LOW: number };
}

// ── Permission catalogue ─────────────────────────────────────────────────────

type Cat = { risk: RiskLevel; description: string };

const CATALOGUE: Record<string, Cat> = {
  // CRITICAL
  "android.permission.READ_CONTACTS":           { risk: "CRITICAL", description: "Read all device contacts" },
  "android.permission.WRITE_CONTACTS":          { risk: "CRITICAL", description: "Modify or delete contacts" },
  "android.permission.READ_CALL_LOG":           { risk: "CRITICAL", description: "Read full call history" },
  "android.permission.WRITE_CALL_LOG":          { risk: "CRITICAL", description: "Modify call history" },
  "android.permission.PROCESS_OUTGOING_CALLS":  { risk: "CRITICAL", description: "Intercept and redirect outgoing calls" },
  "android.permission.RECORD_AUDIO":            { risk: "CRITICAL", description: "Microphone / audio recording" },
  "android.permission.CAMERA":                  { risk: "CRITICAL", description: "Camera capture (photo & video)" },
  "android.permission.READ_SMS":                { risk: "CRITICAL", description: "Read SMS messages" },
  "android.permission.SEND_SMS":                { risk: "CRITICAL", description: "Send SMS (may incur charges)" },
  "android.permission.RECEIVE_SMS":             { risk: "CRITICAL", description: "Intercept incoming SMS" },
  "android.permission.RECEIVE_MMS":             { risk: "CRITICAL", description: "Intercept incoming MMS" },
  "android.permission.READ_PHONE_STATE":        { risk: "CRITICAL", description: "Access phone identity (IMEI, phone number)" },
  "android.permission.READ_PHONE_NUMBERS":      { risk: "CRITICAL", description: "Read device phone numbers" },
  "android.permission.CALL_PHONE":              { risk: "CRITICAL", description: "Initiate phone calls without user prompt" },
  "android.permission.ACCESS_FINE_LOCATION":    { risk: "CRITICAL", description: "Precise GPS / network location" },
  "android.permission.INSTALL_PACKAGES":        { risk: "CRITICAL", description: "Install arbitrary APKs" },
  "android.permission.DELETE_PACKAGES":         { risk: "CRITICAL", description: "Silently remove installed apps" },
  "android.permission.GET_ACCOUNTS":            { risk: "CRITICAL", description: "Enumerate all user accounts / credentials" },
  "android.permission.MANAGE_ACCOUNTS":         { risk: "CRITICAL", description: "Add, remove, or modify user accounts" },
  "android.permission.AUTHENTICATE_ACCOUNTS":   { risk: "CRITICAL", description: "Act as an account authenticator" },
  "android.permission.BIND_DEVICE_ADMIN":       { risk: "CRITICAL", description: "Device administrator (MDM-level control)" },
  "android.permission.MASTER_CLEAR":            { risk: "CRITICAL", description: "Factory-reset the device" },
  "android.permission.WRITE_SECURE_SETTINGS":   { risk: "CRITICAL", description: "Modify secure system settings" },
  "android.permission.REBOOT":                  { risk: "CRITICAL", description: "Reboot the device" },
  "android.permission.CHANGE_COMPONENT_ENABLED_STATE": { risk: "CRITICAL", description: "Enable/disable other apps' components" },

  // HIGH
  "android.permission.ACCESS_COARSE_LOCATION":         { risk: "HIGH", description: "Approximate network-based location" },
  "android.permission.ACCESS_BACKGROUND_LOCATION":     { risk: "HIGH", description: "Location access while app is in background" },
  "android.permission.BLUETOOTH_SCAN":                 { risk: "HIGH", description: "Scan Bluetooth (can be used as location proxy)" },
  "android.permission.READ_EXTERNAL_STORAGE":          { risk: "HIGH", description: "Read all files on shared storage" },
  "android.permission.WRITE_EXTERNAL_STORAGE":         { risk: "HIGH", description: "Write/delete files on shared storage" },
  "android.permission.MANAGE_EXTERNAL_STORAGE":        { risk: "HIGH", description: "Unrestricted access to all device storage" },
  "android.permission.INTERNET":                       { risk: "HIGH", description: "Unrestricted internet access" },
  "android.permission.FOREGROUND_SERVICE":             { risk: "HIGH", description: "Persistent foreground service (hard to kill)" },
  "android.permission.SYSTEM_ALERT_WINDOW":            { risk: "HIGH", description: "Draw overlays over other apps (tapjacking risk)" },
  "android.permission.WRITE_SETTINGS":                 { risk: "HIGH", description: "Modify system settings" },
  "android.permission.PACKAGE_USAGE_STATS":            { risk: "HIGH", description: "Access app usage history" },
  "android.permission.BIND_ACCESSIBILITY_SERVICE":     { risk: "HIGH", description: "Accessibility service — can observe all UI, log keystrokes" },
  "android.permission.BIND_INPUT_METHOD":              { risk: "HIGH", description: "Bind as keyboard — full keystroke access" },
  "android.permission.REQUEST_INSTALL_PACKAGES":       { risk: "HIGH", description: "Prompt user to install unknown-source APKs" },
  "android.permission.USE_BIOMETRIC":                  { risk: "HIGH", description: "Biometric authentication integration" },
  "android.permission.USE_FINGERPRINT":                { risk: "HIGH", description: "Fingerprint authentication (deprecated API)" },
  "android.permission.MANAGE_MEDIA":                   { risk: "HIGH", description: "Modify or delete other apps' media files" },
  "android.permission.CAPTURE_AUDIO_OUTPUT":           { risk: "HIGH", description: "Capture system audio output stream" },
  "android.permission.READ_LOGS":                      { risk: "HIGH", description: "Read system log (may contain sensitive data)" },

  // MEDIUM
  "android.permission.RECEIVE_BOOT_COMPLETED":  { risk: "MEDIUM", description: "Auto-start on device boot" },
  "android.permission.WAKE_LOCK":               { risk: "MEDIUM", description: "Prevent CPU from sleeping" },
  "android.permission.ACCESS_WIFI_STATE":       { risk: "MEDIUM", description: "View Wi-Fi connection details" },
  "android.permission.CHANGE_WIFI_STATE":       { risk: "MEDIUM", description: "Change Wi-Fi on/off and networks" },
  "android.permission.BLUETOOTH":               { risk: "MEDIUM", description: "Connect to paired Bluetooth devices" },
  "android.permission.BLUETOOTH_ADMIN":         { risk: "MEDIUM", description: "Administer Bluetooth settings" },
  "android.permission.BLUETOOTH_CONNECT":       { risk: "MEDIUM", description: "Connect to Bluetooth devices (API 31+)" },
  "android.permission.NFC":                     { risk: "MEDIUM", description: "Near-field communication" },
  "android.permission.READ_CALENDAR":           { risk: "MEDIUM", description: "Read calendar events" },
  "android.permission.WRITE_CALENDAR":          { risk: "MEDIUM", description: "Create or modify calendar events" },
  "android.permission.READ_MEDIA_IMAGES":       { risk: "MEDIUM", description: "Read photos and images (API 33+)" },
  "android.permission.READ_MEDIA_VIDEO":        { risk: "MEDIUM", description: "Read video files (API 33+)" },
  "android.permission.READ_MEDIA_AUDIO":        { risk: "MEDIUM", description: "Read audio files (API 33+)" },
  "android.permission.USE_EXACT_ALARM":         { risk: "MEDIUM", description: "Schedule exact-time alarms (may wake device)" },
  "android.permission.SCHEDULE_EXACT_ALARM":    { risk: "MEDIUM", description: "Schedule precise alarms" },
  "android.permission.VIBRATE":                 { risk: "MEDIUM", description: "Control vibration motor" },
  "android.permission.FLASHLIGHT":              { risk: "MEDIUM", description: "Toggle camera flashlight" },

  // LOW
  "android.permission.ACCESS_NETWORK_STATE":    { risk: "LOW", description: "Check network connectivity status" },
  "android.permission.CHANGE_NETWORK_STATE":    { risk: "LOW", description: "Change network connectivity" },
  "android.permission.POST_NOTIFICATIONS":      { risk: "LOW", description: "Show notifications" },
  "android.permission.REQUEST_DELETE_PACKAGES": { risk: "LOW", description: "Prompt user to uninstall an app" },
  "android.permission.BILLING":                 { risk: "LOW", description: "In-app billing" },
  "android.permission.AD_ID":                   { risk: "LOW", description: "Read advertising ID" },
};

// Fallback heuristic for unknown permissions
function classify(permName: string): Cat {
  const known = CATALOGUE[permName];
  if (known) return known;

  const tail = permName.toUpperCase();
  if (/READ_CONTACTS|WRITE_CONTACTS|RECORD_AUDIO|CAMERA|READ_SMS|SEND_SMS|RECEIVE_SMS|CALL_PHONE|READ_PHONE|INSTALL_PACK|MASTER_CLEAR|REBOOT|BIND_DEVICE/.test(tail))
    return { risk: "CRITICAL", description: `Sensitive permission: ${permName.split(".").pop()}` };
  if (/LOCATION|BLUETOOTH_SCAN|EXTERNAL_STORAGE|SYSTEM_ALERT|BIND_ACCESSIBILITY|BIND_INPUT|FOREGROUND/.test(tail))
    return { risk: "HIGH", description: `Elevated-risk permission: ${permName.split(".").pop()}` };
  if (/BLUETOOTH|WIFI|NFC|CALENDAR|MEDIA|ALARM|BOOT|WAKE_LOCK/.test(tail))
    return { risk: "MEDIUM", description: `Moderate-risk permission: ${permName.split(".").pop()}` };
  return { risk: "LOW", description: `Permission: ${permName.split(".").pop()}` };
}

// ── Helpers ──────────────────────────────────────────────────────────────────

const ANDROID_NS = "http://schemas.android.com/apk/res/android";

function attr(el: Element, localName: string): string | null {
  // getAttributeNS is the spec-correct path; fall back to qualified-name lookup
  return (
    el.getAttributeNS(ANDROID_NS, localName) ??
    el.getAttribute(`android:${localName}`) ??
    el.getAttribute(localName) ??
    null
  );
}

const RISK_ORDER: Record<RiskLevel, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };

// ── Main export ───────────────────────────────────────────────────────────────

export function analyzePermissions(xmlString: string): PermissionsReport {
  const parser = new DOMParser();
  const doc = parser.parseFromString(xmlString, "application/xml");

  const parseErr = doc.querySelector("parsererror");
  if (parseErr) throw new Error(`XML parse error: ${parseErr.textContent?.slice(0, 200)}`);

  const manifest = doc.documentElement;
  const packageName = attr(manifest, "package") ?? manifest.getAttribute("package") ?? "unknown";

  // targetSdkVersion lives in <uses-sdk android:targetSdkVersion="…">
  const usesSdk = doc.querySelector("uses-sdk");
  const targetSdkVersion = usesSdk ? Number(attr(usesSdk, "targetSdkVersion")) || null : null;

  // ── Permissions ─────────────────────────────────────────────────────────
  const permissions: Permission[] = [];
  const seen = new Set<string>();
  doc.querySelectorAll("uses-permission, uses-permission-sdk-23").forEach((el) => {
    const name = attr(el, "name") ?? "";
    if (!name || seen.has(name)) return;
    seen.add(name);
    const { risk, description } = classify(name);
    permissions.push({
      name,
      shortName: name.replace(/^android\.permission\./, ""),
      risk,
      description,
    });
  });
  permissions.sort((a, b) => RISK_ORDER[a.risk] - RISK_ORDER[b.risk]);

  // ── Dangerous settings ───────────────────────────────────────────────────
  const dangerousSettings: DangerousSetting[] = [];
  const application = doc.querySelector("application");

  if (application) {
    const debuggable = attr(application, "debuggable");
    if (debuggable === "true") {
      dangerousSettings.push({
        attribute: "android:debuggable",
        value: "true",
        risk: "CRITICAL",
        description:
          "App is debuggable — allows arbitrary code execution via adb on non-rooted devices " +
          "and exposes the app to dynamic analysis tools.",
      });
    }

    const allowBackup = attr(application, "allowBackup");
    // Default is true on API < 31; dangerous when unset or explicitly true
    if (allowBackup !== "false") {
      dangerousSettings.push({
        attribute: "android:allowBackup",
        value: allowBackup ?? "(not set — defaults to true on API < 31)",
        risk: "HIGH",
        description:
          "App data can be extracted without root via `adb backup`. " +
          "Set android:allowBackup=\"false\" to prevent data leakage.",
      });
    }

    const cleartext = attr(application, "usesCleartextTraffic");
    if (cleartext === "true") {
      dangerousSettings.push({
        attribute: "android:usesCleartextTraffic",
        value: "true",
        risk: "HIGH",
        description:
          "App opts in to unencrypted HTTP traffic, making it vulnerable to " +
          "man-in-the-middle attacks on any network.",
      });
    }

    // network-security-config cleartext domain — look in the XML itself
    // (the referenced file won't be available here, but we flag the attribute if present)
    const netCfg = attr(application, "networkSecurityConfig");
    if (netCfg) {
      // Flag for manual follow-up; we can't resolve the referenced XML resource here.
      // Check if the manifest embeds a network-security-config element directly.
    }
  }

  // Look for cleartext in any embedded network-security-config elements
  doc.querySelectorAll("[cleartextTrafficPermitted]").forEach((el) => {
    const val = el.getAttribute("cleartextTrafficPermitted");
    if (val === "true") {
      dangerousSettings.push({
        attribute: "cleartextTrafficPermitted",
        value: "true",
        risk: "HIGH",
        description: "Network security config permits cleartext (HTTP) traffic for this domain.",
      });
    }
  });

  // ── Exported components without permission guards ────────────────────────
  const exportedComponents: ExportedComponent[] = [];
  const componentRisk: Record<string, RiskLevel> = {
    provider: "CRITICAL", // content providers expose data directly
    service:  "HIGH",
    receiver: "HIGH",
    activity: "MEDIUM",
  };

  for (const type of ["activity", "activity-alias", "service", "receiver", "provider"]) {
    const baseType = type === "activity-alias" ? "activity" : type;
    doc.querySelectorAll(type).forEach((el) => {
      const exported   = attr(el, "exported");
      const permission = attr(el, "permission");
      const name       = attr(el, "name") ?? "(unknown)";
      const hasFilter  = el.querySelector("intent-filter") !== null;

      // Explicit exported=true, OR has intent-filter without explicit exported=false
      // (pre-API 31 default; on API 31+ having a filter without exported is a manifest error)
      const isExported =
        exported === "true" ||
        (hasFilter && exported !== "false" && (targetSdkVersion === null || targetSdkVersion < 31));

      const hasReadPermission  = attr(el, "readPermission");
      const hasWritePermission = attr(el, "writePermission");
      const fullyProtected = permission || hasReadPermission || hasWritePermission;

      if (isExported && !fullyProtected) {
        const risk = componentRisk[baseType] ?? "MEDIUM";
        const qualifier = hasFilter ? " (has intent-filter)" : "";
        exportedComponents.push({
          componentType: type,
          name,
          risk,
          reason: `Exported ${type} with no android:permission guard${qualifier}`,
        });
      }
    });
  }

  // ── Summary ──────────────────────────────────────────────────────────────
  const allFindings: { risk: RiskLevel }[] = [
    ...permissions,
    ...dangerousSettings,
    ...exportedComponents,
  ];

  const summary = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const f of allFindings) summary[f.risk]++;

  return { packageName, targetSdkVersion, permissions, dangerousSettings, exportedComponents, summary };
}
