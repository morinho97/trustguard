/**
 * TrustGuard - Network Monitor Utility
 * Tracks outbound requests from a tab, detects third-party trackers,
 * suspicious data exfiltration, and abnormal network behavior.
 */

// ─── Known Tracker / Analytics Domains ───────────────────────────────────────
const KNOWN_TRACKERS = [
  "doubleclick.net", "googleadservices.com", "googlesyndication.com",
  "scorecardresearch.com", "quantserve.com", "hotjar.com",
  "fullstory.com", "mixpanel.com", "segment.com", "amplitude.com",
  "mouseflow.com", "smartlook.com", "clicktale.com", "crazyegg.com",
  "newrelic.com", "datadog-browser-agent.com", "bugsnag.com",
  "logrocket.com", "inspectlet.com", "sessioncam.com"
];

// ─── Suspicious Request Indicators ────────────────────────────────────────────
const SUSPICIOUS_PATTERNS = [
  /exfil/i,
  /steal/i,
  /harvest/i,
  /keylog/i,
  /credential/i,
  /c2\./i,       // Command & Control server pattern
  /command.*control/i,
  /beacon/i,
  /ping\?data=/i
];

// ─── Request type categories that may indicate data leakage ──────────────────
const SENSITIVE_REQUEST_TYPES = ["xmlhttprequest", "fetch", "websocket", "beacon"];

/**
 * In-memory store for per-tab network events
 * Structure: { [tabId]: { requests: [], trackers: Set, suspiciousRequests: [] } }
 */
const tabNetworkStore = {};

/**
 * Initialize network tracking for a tab
 */
export function initTabTracking(tabId) {
  tabNetworkStore[tabId] = {
    requests: [],
    trackers: new Set(),
    suspiciousRequests: [],
    externalDomains: new Set(),
    totalRequests: 0,
    startTime: Date.now()
  };
}

/**
 * Clean up tracking data for a tab (called on tab close)
 */
export function clearTabTracking(tabId) {
  delete tabNetworkStore[tabId];
}

/**
 * Get tracking data for a tab
 */
export function getTabNetworkData(tabId) {
  return tabNetworkStore[tabId] || null;
}

/**
 * Extracts root domain from a URL string
 */
export function getRootDomain(url) {
  try {
    const hostname = new URL(url).hostname;
    const parts = hostname.split(".");
    if (parts.length >= 2) {
      return parts.slice(-2).join(".");
    }
    return hostname;
  } catch {
    return null;
  }
}

/**
 * Check if a request URL matches any known tracker domain
 */
export function isKnownTracker(url) {
  const domain = getRootDomain(url);
  if (!domain) return false;
  return KNOWN_TRACKERS.some(
    (tracker) => domain === tracker || domain.endsWith("." + tracker)
  );
}

/**
 * Check if a URL contains suspicious patterns (C2, exfil, etc.)
 */
export function hasSuspiciousPattern(url) {
  return SUSPICIOUS_PATTERNS.some((pattern) => pattern.test(url));
}

/**
 * Check whether a request is cross-origin relative to the page origin
 */
export function isCrossOrigin(requestUrl, pageOrigin) {
  try {
    const reqDomain = getRootDomain(requestUrl);
    const pageDomain = getRootDomain(pageOrigin);
    return reqDomain !== pageDomain;
  } catch {
    return true; // Assume cross-origin if we can't parse
  }
}

/**
 * Analyze and record a single network request for a given tab.
 * Called from background.js webRequest listener.
 *
 * @param {number} tabId
 * @param {string} requestUrl - The URL being requested
 * @param {string} requestType - Type: xmlhttprequest, fetch, script, image, etc.
 * @param {string} pageUrl - The URL of the current page (for cross-origin check)
 * @returns {object} analysis result
 */
export function recordRequest(tabId, requestUrl, requestType, pageUrl) {
  if (!tabNetworkStore[tabId]) {
    initTabTracking(tabId);
  }

  const store = tabNetworkStore[tabId];
  store.totalRequests++;

  const analysis = {
    url: requestUrl,
    type: requestType,
    timestamp: Date.now(),
    flags: []
  };

  // ── Check tracker ───────────────────────────────────────────────────────────
  if (isKnownTracker(requestUrl)) {
    const domain = getRootDomain(requestUrl);
    store.trackers.add(domain);
    analysis.flags.push("tracker");
  }

  // ── Check suspicious URL pattern ────────────────────────────────────────────
  if (hasSuspiciousPattern(requestUrl)) {
    analysis.flags.push("suspicious_pattern");
    store.suspiciousRequests.push(analysis);
  }

  // ── Check cross-origin data requests ────────────────────────────────────────
  if (pageUrl && isCrossOrigin(requestUrl, pageUrl)) {
    const extDomain = getRootDomain(requestUrl);
    if (extDomain) store.externalDomains.add(extDomain);

    // Flag cross-origin sensitive requests (XHR, Fetch, Beacon) as potential data leaks
    if (SENSITIVE_REQUEST_TYPES.includes(requestType?.toLowerCase())) {
      analysis.flags.push("cross_origin_data");
    }
  }

  // Store the request record
  store.requests.push(analysis);

  return analysis;
}

/**
 * Generate a security summary for a tab's network activity
 */
export function generateNetworkReport(tabId) {
  const store = tabNetworkStore[tabId];
  if (!store) {
    return { error: "No data for tab" };
  }

  const durationMs = Date.now() - store.startTime;
  const trackerList = Array.from(store.trackers);
  const externalDomainList = Array.from(store.externalDomains);
  const crossOriginDataRequests = store.requests.filter((r) =>
    r.flags.includes("cross_origin_data")
  );

  // ── Risk scoring ─────────────────────────────────────────────────────────────
  let riskScore = 0;
  const warnings = [];

  if (trackerList.length >= 5) {
    riskScore += 20;
    warnings.push(`High tracker count: ${trackerList.length} trackers detected`);
  } else if (trackerList.length >= 2) {
    riskScore += 10;
  }

  if (store.suspiciousRequests.length > 0) {
    riskScore += 40;
    warnings.push(
      `${store.suspiciousRequests.length} suspicious network request(s) detected`
    );
  }

  if (crossOriginDataRequests.length > 10) {
    riskScore += 25;
    warnings.push(
      `Excessive cross-origin data requests: ${crossOriginDataRequests.length}`
    );
  }

  if (externalDomainList.length > 20) {
    riskScore += 15;
    warnings.push(`Connecting to ${externalDomainList.length} external domains`);
  }

  riskScore = Math.min(riskScore, 100);

  return {
    tabId,
    totalRequests: store.totalRequests,
    trackerCount: trackerList.length,
    trackers: trackerList,
    externalDomains: externalDomainList,
    crossOriginDataRequests: crossOriginDataRequests.length,
    suspiciousRequests: store.suspiciousRequests,
    riskScore,
    warnings,
    durationMs
  };
}
