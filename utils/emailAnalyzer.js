/**
 * TrustGuard - Email Analyzer Utility
 * Zero-trust email security: analyzes sender, subject, snippet, and links
 * from webmail hover events. No background scanning — on-demand only.
 */

import { analyzeURL } from "./urlAnalyzer.js";

// ─── Suspicious sender patterns ───────────────────────────────────────────────
const SUSPICIOUS_SENDER_PATTERNS = [
  /no[_-]?reply.*@(?!.*\.(com|org|gov|edu)$)/i,
  /noreply@\d+\./i,
  /@.*\.(xyz|top|click|online|site|win|loan|gq|ml|cf|ga|tk|pw|cc|buzz|icu)\b/i,
];

// ─── Free email providers (slightly elevated risk for business context) ───────
const FREE_EMAIL_PROVIDERS = [
  "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "protonmail.com",
  "icloud.com", "aol.com", "mail.com", "yandex.com", "zoho.com"
];

// ─── Urgency/social engineering keywords in subjects ─────────────────────────
const URGENCY_KEYWORDS = [
  "urgent", "immediately", "action required", "account suspended",
  "verify your", "confirm your", "unusual activity", "security alert",
  "limited time", "your account", "has been compromised", "click here",
  "update your", "invoice attached", "payment required", "won", "winner",
  "congratulations", "selected", "reward", "gift card", "wire transfer",
  "password expired", "unusual sign", "blocked", "unauthorized"
];

// ─── Display name spoofing patterns ──────────────────────────────────────────
const BRAND_DISPLAY_NAMES = [
  "paypal", "google", "microsoft", "apple", "amazon", "netflix",
  "facebook", "instagram", "twitter", "linkedin", "dropbox",
  "chase", "wells fargo", "bank of america", "citibank", "irs",
  "fedex", "dhl", "ups", "usps", "ebay", "walmart", "steam", "discord"
];

/**
 * Analyze email sender for spoofing and suspicious patterns
 * @param {string} displayName - The visible "From" name
 * @param {string} emailAddress - The actual email address
 * @returns {object} analysis
 */
export function analyzeSender(displayName, emailAddress) {
  const warnings = [];
  let riskScore = 0;

  const emailLower = (emailAddress || "").toLowerCase();
  const nameLower = (displayName || "").toLowerCase();

  // ── Extract domain ─────────────────────────────────────────────────────────
  const atIndex = emailLower.indexOf("@");
  const senderDomain = atIndex >= 0 ? emailLower.slice(atIndex + 1) : "";

  // ── 1. Display name claims to be a brand but email domain doesn't match ────
  for (const brand of BRAND_DISPLAY_NAMES) {
    if (nameLower.includes(brand)) {
      // Check if the actual sending domain matches the brand
      const domainMatchesBrand = senderDomain.includes(brand.replace(/\s+/g, ""));
      if (!domainMatchesBrand) {
        riskScore += 60;
        warnings.push(`🚨 Display name claims to be "${displayName}" but email is from ${senderDomain} — likely spoofing`);
        break;
      }
    }
  }

  // ── 2. Suspicious TLD in sender domain ─────────────────────────────────────
  if (SUSPICIOUS_SENDER_PATTERNS.some(p => p.test(emailLower))) {
    riskScore += 30;
    warnings.push(`⚠ Sender email uses a suspicious domain pattern: ${senderDomain}`);
  }

  // ── 3. Free email provider sending as a business ──────────────────────────
  if (FREE_EMAIL_PROVIDERS.includes(senderDomain)) {
    riskScore += 10;
    warnings.push(`ℹ Sent from free email provider (${senderDomain}) — verify sender identity`);
  }

  // ── 4. Numeric/random local part (generated addresses) ────────────────────
  const localPart = emailLower.slice(0, atIndex);
  if (/^\d{6,}$/.test(localPart) || /^[a-z0-9]{20,}$/.test(localPart)) {
    riskScore += 20;
    warnings.push(`⚠ Sender has a randomly generated email address`);
  }

  return {
    displayName,
    emailAddress,
    senderDomain,
    riskScore: Math.min(riskScore, 100),
    warnings
  };
}

/**
 * Analyze email subject for urgency/social engineering cues
 * @param {string} subject
 * @returns {object}
 */
export function analyzeSubject(subject) {
  const subjectLower = (subject || "").toLowerCase();
  const warnings = [];
  let riskScore = 0;

  const matched = URGENCY_KEYWORDS.filter(kw => subjectLower.includes(kw));
  if (matched.length >= 3) {
    riskScore += 40;
    warnings.push(`🚨 Multiple urgency triggers in subject: "${matched.slice(0,3).join('", "')}"`);
  } else if (matched.length > 0) {
    riskScore += matched.length * 10;
    warnings.push(`⚠ Urgency language in subject: "${matched.join('", "')}"`);
  }

  // All-caps words (aggression / urgency pattern)
  const capsWords = (subject || "").match(/\b[A-Z]{4,}\b/g) || [];
  if (capsWords.length >= 2) {
    riskScore += 10;
    warnings.push(`⚠ Aggressive capitalization: ${capsWords.join(", ")}`);
  }

  return {
    subject,
    riskScore: Math.min(riskScore, 60),
    matchedKeywords: matched,
    warnings
  };
}

/**
 * Extract URLs from email body/snippet text
 * @param {string} text - Email body snippet or raw HTML
 * @returns {string[]} array of URLs found
 */
export function extractURLsFromText(text) {
  if (!text) return [];
  const urlRegex = /https?:\/\/[^\s"'<>]+/gi;
  return [...new Set((text.match(urlRegex) || []).map(u => u.replace(/[.,;:!?)'">]+$/, "")))];
}

/**
 * Analyze links found in email body
 * @param {string[]} urls
 * @returns {object[]} array of URL analyses
 */
export function analyzeEmailLinks(urls) {
  return urls.slice(0, 10).map(url => {
    const analysis = analyzeURL(url);
    return { url, ...analysis };
  });
}

/**
 * Full email analysis pipeline — called on hover
 * @param {object} emailData - { displayName, emailAddress, subject, bodySnippet }
 * @returns {object} comprehensive risk report
 */
export function analyzeEmail(emailData) {
  const { displayName = "", emailAddress = "", subject = "", bodySnippet = "" } = emailData;

  const senderAnalysis = analyzeSender(displayName, emailAddress);
  const subjectAnalysis = analyzeSubject(subject);
  const extractedUrls = extractURLsFromText(bodySnippet);
  const linkAnalyses = analyzeEmailLinks(extractedUrls);

  // Highest link risk score
  const maxLinkRisk = linkAnalyses.reduce((max, l) => Math.max(max, l.riskScore || 0), 0);
  const highRiskLinks = linkAnalyses.filter(l => l.riskScore >= 30);

  const linkWarnings = highRiskLinks.map(l =>
    `⚠ Suspicious link: ${l.url.substring(0, 60)} (Score: ${l.riskScore})`
  );

  // Composite score
  const totalScore = Math.min(
    senderAnalysis.riskScore * 0.4 +
    subjectAnalysis.riskScore * 0.3 +
    maxLinkRisk * 0.3,
    100
  );

  const allWarnings = [
    ...senderAnalysis.warnings,
    ...subjectAnalysis.warnings,
    ...linkWarnings
  ];

  let riskLevel = "safe";
  if (totalScore >= 70) riskLevel = "critical";
  else if (totalScore >= 50) riskLevel = "high";
  else if (totalScore >= 30) riskLevel = "medium";
  else if (totalScore >= 10) riskLevel = "low";

  return {
    riskScore: Math.round(totalScore),
    riskLevel,
    warnings: allWarnings,
    sender: senderAnalysis,
    subject: subjectAnalysis,
    links: linkAnalyses,
    suspiciousLinkCount: highRiskLinks.length,
    extractedUrlCount: extractedUrls.length,
    analysisMethod: "zero_trust_heuristic_v1"
  };
}
