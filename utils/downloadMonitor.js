/**
 * TrustGuard - Download Monitor Utility
 * Detects suspicious downloads: unexpected file types, silent downloads,
 * or downloads originating from suspicious domains.
 */

// ─── High-risk file extensions ─────────────────────────────────────────────
const HIGH_RISK_EXTENSIONS = [
  ".exe", ".bat", ".cmd", ".com", ".pif", ".scr",   // Windows executables
  ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",    // Script files
  ".ps1", ".psm1", ".psd1",                          // PowerShell
  ".msi", ".msp", ".mst",                            // Windows installers
  ".dll", ".sys", ".drv",                            // System files
  ".hta", ".cpl",                                    // HTML App / Control Panel
  ".jar", ".jnlp",                                   // Java
  ".dmg", ".pkg",                                    // macOS installers
  ".sh", ".bash", ".zsh",                            // Unix scripts
  ".apk",                                            // Android packages
];

// ─── Medium-risk extensions (potentially dangerous in context) ──────────────
const MEDIUM_RISK_EXTENSIONS = [
  ".zip", ".rar", ".7z", ".tar", ".gz",              // Archives (may contain malware)
  ".doc", ".docm", ".xls", ".xlsm", ".ppt", ".pptm", // Macro-enabled Office docs
  ".pdf",                                            // PDFs can contain exploits
  ".iso", ".img",                                    // Disk images
  ".lnk",                                            // Windows shortcuts
];

// ─── MIME types that are suspicious ─────────────────────────────────────────
const SUSPICIOUS_MIME_TYPES = [
  "application/x-msdownload",
  "application/x-executable",
  "application/x-sh",
  "application/x-msdos-program",
  "application/octet-stream",
  "application/x-java-archive"
];

// ─── Trusted download domains (unlikely to be malicious) ────────────────────
const TRUSTED_DOWNLOAD_DOMAINS = [
  "github.com", "githubusercontent.com",
  "microsoft.com", "google.com", "apple.com",
  "mozilla.org", "adobe.com", "dropbox.com",
  "drive.google.com", "dl.google.com", "download.microsoft.com"
];

/**
 * Extract file extension from a filename or URL path
 */
function getFileExtension(filename) {
  if (!filename) return "";
  const lastDot = filename.lastIndexOf(".");
  if (lastDot === -1) return "";
  return filename.substring(lastDot).toLowerCase();
}

/**
 * Check if a download domain is trusted
 */
function isTrustedDomain(url) {
  try {
    const hostname = new URL(url).hostname.toLowerCase();
    return TRUSTED_DOWNLOAD_DOMAINS.some(
      (trusted) => hostname === trusted || hostname.endsWith("." + trusted)
    );
  } catch {
    return false;
  }
}

/**
 * Analyze a Chrome download item for security risks
 *
 * @param {object} downloadItem - Chrome downloads.DownloadItem object
 * @returns {object} risk assessment
 */
export function analyzeDownload(downloadItem) {
  const result = {
    id: downloadItem.id,
    filename: downloadItem.filename,
    url: downloadItem.url,
    finalUrl: downloadItem.finalUrl,
    mime: downloadItem.mime,
    fileSize: downloadItem.fileSize,
    riskLevel: "safe",
    riskScore: 0,
    warnings: [],
    shouldBlock: false,
    shouldWarn: false
  };

  const filename = downloadItem.filename || downloadItem.url || "";
  const extension = getFileExtension(filename);
  const downloadUrl = downloadItem.url || downloadItem.finalUrl || "";

  // ── 1. High-risk file extension ────────────────────────────────────────────
  if (HIGH_RISK_EXTENSIONS.includes(extension)) {
    result.riskScore += 60;
    result.warnings.push(
      `🚨 High-risk file type: ${extension} files can execute malicious code`
    );
    result.shouldWarn = true;
  }

  // ── 2. Medium-risk file extension ─────────────────────────────────────────
  else if (MEDIUM_RISK_EXTENSIONS.includes(extension)) {
    result.riskScore += 25;
    result.warnings.push(
      `⚠ Medium-risk file type: ${extension} — verify the source`
    );
  }

  // ── 3. Suspicious MIME type ────────────────────────────────────────────────
  if (downloadItem.mime && SUSPICIOUS_MIME_TYPES.includes(downloadItem.mime)) {
    result.riskScore += 20;
    result.warnings.push(`⚠ Suspicious MIME type: ${downloadItem.mime}`);
  }

  // ── 4. Untrusted domain ────────────────────────────────────────────────────
  if (downloadUrl && !isTrustedDomain(downloadUrl)) {
    result.riskScore += 20;
    result.warnings.push("⚠ Download is from an unrecognized or untrusted domain");
  }

  // ── 5. No referrer / silent download ──────────────────────────────────────
  if (!downloadItem.referrer || downloadItem.referrer === "") {
    result.riskScore += 15;
    result.warnings.push("⚠ Download has no referrer — possibly triggered silently");
  }

  // ── 6. Very large file from unknown source ─────────────────────────────────
  if (downloadItem.fileSize > 100 * 1024 * 1024 && !isTrustedDomain(downloadUrl)) {
    result.riskScore += 10;
    result.warnings.push("⚠ Large file download from untrusted source");
  }

  // ── 7. Extension mismatch (e.g. .pdf but MIME is .exe) ────────────────────
  if (
    downloadItem.mime &&
    extension === ".pdf" &&
    downloadItem.mime.includes("executable")
  ) {
    result.riskScore += 50;
    result.warnings.push(
      "🚨 EXTENSION MISMATCH: File claims to be PDF but is executable — likely malware"
    );
    result.shouldBlock = true;
  }

  // ── Cap score ──────────────────────────────────────────────────────────────
  result.riskScore = Math.min(result.riskScore, 100);

  // ── Assign risk level ──────────────────────────────────────────────────────
  if (result.riskScore >= 80) {
    result.riskLevel = "critical";
    result.shouldBlock = true;
  } else if (result.riskScore >= 55) {
    result.riskLevel = "high";
    result.shouldWarn = true;
  } else if (result.riskScore >= 30) {
    result.riskLevel = "medium";
  } else if (result.riskScore >= 10) {
    result.riskLevel = "low";
  } else {
    result.riskLevel = "safe";
  }

  return result;
}

/**
 * Format a human-readable notification message for a risky download
 */
export function formatDownloadAlert(analysis) {
  const filename = analysis.filename
    ? analysis.filename.split("/").pop().split("\\").pop()
    : "Unknown file";

  const levelEmoji = {
    critical: "🚨",
    high: "⚠️",
    medium: "⚠",
    low: "ℹ",
    safe: "✅"
  };

  return {
    title: `TrustGuard: ${levelEmoji[analysis.riskLevel]} ${analysis.riskLevel.toUpperCase()} download risk`,
    message: `File: ${filename}\nRisk Score: ${analysis.riskScore}/100\n${analysis.warnings[0] || ""}`,
    riskLevel: analysis.riskLevel
  };
}

/**
 * In-memory log of download events during this session
 */
const downloadLog = [];

export function logDownload(analysis) {
  downloadLog.push({ ...analysis, loggedAt: Date.now() });
}

export function getDownloadLog() {
  return [...downloadLog];
}
