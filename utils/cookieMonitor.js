/**
 * TrustGuard - Cookie Monitor Utility
 * Monitors cookies for tracking, supercookies, session fixation,
 * and cookie bombing without storing sensitive values.
 */

// ─── Known Tracking Cookie Names / Prefixes ────────────────────────────────
const TRACKING_COOKIE_PATTERNS = [
  /^_ga/i, /^_gid/i, /^_gat/i,       // Google Analytics
  /^_fbp/i, /^_fbc/i,                 // Facebook Pixel
  /^__utma/i, /^__utmz/i,             // Legacy GA
  /^_hjid/i, /^_hjSession/i,          // Hotjar
  /^mp_/i,                            // Mixpanel
  /^amplitude_/i,                     // Amplitude
  /^ajs_/i,                           // Segment
  /^intercom-/i,                      // Intercom
  /^__stripe/i,                       // Stripe (analytics)
  /^_twitter_sess/i,                  // Twitter
  /^IDE$/i, /^DSID$/i,                // DoubleClick
  /^MUID$/i, /^MUIDB$/i,              // Microsoft
];

// ─── Auth-related cookie names (sensitive) ────────────────────────────────
const AUTH_COOKIE_PATTERNS = [
  /^session/i, /^sess/i, /^auth/i, /^token/i,
  /^jwt/i, /^access_token/i, /^refresh_token/i,
  /^PHPSESSID/i, /^JSESSIONID/i, /^ASP\.NET_SessionId/i,
  /^connect\.sid/i, /^laravel_session/i,
];

// In-memory store for cookie events (metadata only, never values)
const cookieLog = [];
const cookieWriteTimestamps = []; // For flood detection
const FLOOD_WINDOW_MS = 5000;
const FLOOD_THRESHOLD = 15;

/**
 * Classify a cookie by its name
 */
export function classifyCookie(name) {
  const flags = [];

  if (TRACKING_COOKIE_PATTERNS.some(p => p.test(name))) {
    flags.push("tracking");
  }

  if (AUTH_COOKIE_PATTERNS.some(p => p.test(name))) {
    flags.push("auth");
  }

  return flags;
}

/**
 * Analyze a cookie change event from chrome.cookies.onChanged
 * Stores ONLY metadata — never the cookie value.
 *
 * @param {object} changeInfo - { removed, cookie, cause }
 * @returns {object} analysis result
 */
export function analyzeCookieChange(changeInfo) {
  const { removed, cookie, cause } = changeInfo;
  const now = Date.now();

  const meta = {
    name: cookie.name,
    domain: cookie.domain,
    secure: cookie.secure,
    httpOnly: cookie.httpOnly,
    sameSite: cookie.sameSite,
    expirationDate: cookie.expirationDate,
    session: cookie.session,
    removed,
    cause,
    timestamp: now,
    flags: [],
    riskLevel: "safe"
  };

  const flags = classifyCookie(cookie.name);
  meta.flags.push(...flags);

  // ── Supercookie detection: expiry > 1 year ─────────────────────────────
  if (!cookie.session && cookie.expirationDate) {
    const expiresInDays = (cookie.expirationDate * 1000 - now) / 86400000;
    if (expiresInDays > 365) {
      meta.flags.push("supercookie");
      meta.riskLevel = "medium";
    }
  }

  // ── Missing security flags on auth cookies ─────────────────────────────
  if (flags.includes("auth")) {
    if (!cookie.secure) {
      meta.flags.push("auth_insecure"); // Auth cookie over HTTP
      meta.riskLevel = "high";
    }
    if (!cookie.httpOnly) {
      meta.flags.push("auth_accessible_js"); // JS can read auth cookie
      meta.riskLevel = "high";
    }
    meta.riskLevel = meta.riskLevel === "safe" ? "medium" : meta.riskLevel;
  }

  // ── Cookie flood detection ─────────────────────────────────────────────
  if (!removed) {
    cookieWriteTimestamps.push(now);
    // Clean up old timestamps
    const cutoff = now - FLOOD_WINDOW_MS;
    while (cookieWriteTimestamps.length > 0 && cookieWriteTimestamps[0] < cutoff) {
      cookieWriteTimestamps.shift();
    }
    if (cookieWriteTimestamps.length >= FLOOD_THRESHOLD) {
      meta.flags.push("cookie_flood");
      meta.riskLevel = "high";
    }
  }

  // Store in log (capped at 200 entries)
  cookieLog.push(meta);
  if (cookieLog.length > 200) cookieLog.shift();

  return meta;
}

/**
 * Get cookie log for a specific domain (anonymized metadata)
 */
export function getCookieLogForDomain(domain) {
  const clean = domain.replace(/^\./, "");
  return cookieLog.filter(entry => {
    const entryDomain = entry.domain.replace(/^\./, "");
    return entryDomain === clean || entryDomain.endsWith("." + clean) || clean.endsWith("." + entryDomain);
  });
}

/**
 * Get all cookie log entries
 */
export function getAllCookieLogs() {
  return [...cookieLog];
}

/**
 * Get a privacy report for the current domain
 */
export function generateCookieReport(domain) {
  const entries = getCookieLogForDomain(domain);
  const active = entries.filter(e => !e.removed);

  const trackingCookies = active.filter(e => e.flags.includes("tracking"));
  const authCookies = active.filter(e => e.flags.includes("auth"));
  const supercookies = active.filter(e => e.flags.includes("supercookie"));
  const insecureAuth = active.filter(e => e.flags.includes("auth_insecure") || e.flags.includes("auth_accessible_js"));

  const warnings = [];

  if (trackingCookies.length > 0) {
    warnings.push(`🔍 ${trackingCookies.length} tracking cookie(s) detected (${trackingCookies.slice(0,3).map(c=>c.name).join(", ")})`);
  }
  if (insecureAuth.length > 0) {
    warnings.push(`🚨 ${insecureAuth.length} auth cookie(s) with weak security flags`);
  }
  if (supercookies.length > 0) {
    warnings.push(`⚠ ${supercookies.length} long-lived cookie(s) (>1 year expiry) — possible supercookie`);
  }

  const riskScore = Math.min(
    trackingCookies.length * 5 +
    insecureAuth.length * 25 +
    supercookies.length * 10,
    100
  );

  return {
    domain,
    totalCookies: active.length,
    trackingCount: trackingCookies.length,
    authCount: authCookies.length,
    supercookieCount: supercookies.length,
    insecureAuthCount: insecureAuth.length,
    recentEntries: entries.slice(-10),
    warnings,
    riskScore,
    riskLevel: riskScore >= 50 ? "high" : riskScore >= 20 ? "medium" : riskScore > 0 ? "low" : "safe"
  };
}

/**
 * Purge entries older than 7 days
 */
export function purgeStaleCookieLogs() {
  const cutoff = Date.now() - 7 * 24 * 60 * 60 * 1000;
  let i = 0;
  while (i < cookieLog.length && cookieLog[i].timestamp < cutoff) i++;
  cookieLog.splice(0, i);
}
