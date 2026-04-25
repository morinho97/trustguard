/**
 * TrustGuard - URL Analyzer Utility (v2.0)
 * Multi-layer analysis: heuristics → Google Safe Browsing → RDAP → AbuseIPDB
 * All API calls are free, rate-limited, and triggered only when heuristic score warrants.
 */

// ─── Known Brand Domains (targets for spoofing) ─────────────────────────────
const KNOWN_BRANDS = [
  "paypal", "google", "facebook", "microsoft", "apple", "amazon",
  "netflix", "instagram", "twitter", "linkedin", "dropbox", "github",
  "chase", "wellsfargo", "bankofamerica", "citibank", "irs", "fedex",
  "dhl", "ups", "usps", "ebay", "walmart", "steam", "discord",
  "coinbase", "binance", "robinhood", "zoom", "slack", "adobe"
];

// ─── Suspicious Keywords Often Found in Phishing URLs ────────────────────────
const PHISHING_KEYWORDS = [
  "login", "signin", "sign-in", "verify", "verification", "secure",
  "security", "update", "account", "password", "credential", "confirm",
  "wallet", "recover", "unlock", "suspended", "limited", "urgent",
  "alert", "click-here", "free", "winner", "prize", "claim", "bonus",
  "invoice", "payment", "billing", "support", "helpdesk", "ticket"
];

// ─── Suspicious TLDs ──────────────────────────────────────────────────────────
const SUSPICIOUS_TLDS = [
  ".xyz", ".top", ".click", ".link", ".online", ".site", ".win",
  ".loan", ".gq", ".ml", ".cf", ".ga", ".tk", ".pw", ".cc",
  ".biz", ".info", ".buzz", ".icu", ".vip", ".life", ".live"
];

// ─── Known Malicious Domains (simplified blocklist) ───────────────────────────
const BLOCKLIST = [
  "malware-domain.com", "phishing-test.example", "evil-site.xyz",
  "steal-creds.top", "fake-paypal.com"
];

// ─── Trusted Domains (Safe-list for common false-positive reduction) ──────────
const TRUSTED_DOMAINS = [
  "google.com", "microsoft.com", "apple.com", "amazon.com", "facebook.com",
  "twitter.com", "linkedin.com", "github.com", "stackoverflow.com",
  "youtube.com", "wikipedia.org", "reddit.com", "instagram.com"
];

// ─── Google Safe Browsing API Config ─────────────────────────────────────────
// Users can set their own free key in extension options.
// Without a key, this layer is skipped gracefully.
const GSB_API_BASE = "https://safebrowsing.googleapis.com/v4/threatMatches:find";
const ABUSEIPDB_API_BASE = "https://api.abuseipdb.com/api/v2/check";

// In-memory cache to avoid re-querying recent URLs
const analysisCache = new Map();
const CACHE_TTL_MS = 10 * 60 * 1000; // 10 minutes

// ─── Levenshtein Distance ─────────────────────────────────────────────────────
function levenshtein(a, b) {
  const matrix = [];
  for (let i = 0; i <= b.length; i++) matrix[i] = [i];
  for (let j = 0; j <= a.length; j++) matrix[0][j] = j;
  for (let i = 1; i <= b.length; i++) {
    for (let j = 1; j <= a.length; j++) {
      matrix[i][j] = b[i - 1] === a[j - 1]
        ? matrix[i - 1][j - 1]
        : Math.min(matrix[i - 1][j - 1] + 1, matrix[i][j - 1] + 1, matrix[i - 1][j] + 1);
    }
  }
  return matrix[b.length][a.length];
}

function extractDomainRoot(hostname) {
  const parts = hostname.replace(/^www\./, "").split(".");
  return parts.length >= 2 ? parts[parts.length - 2] : hostname;
}

function checkDomainSpoofing(hostname) {
  const domainRoot = extractDomainRoot(hostname).toLowerCase();
  for (const brand of KNOWN_BRANDS) {
    if (domainRoot === brand.toLowerCase()) continue;
    const dist = levenshtein(domainRoot, brand.toLowerCase());
    if (dist > 0 && dist <= 2 && domainRoot.length > 3) {
      return { isSpoofing: true, resembles: brand, distance: dist };
    }
    if (domainRoot.includes(brand.toLowerCase()) && domainRoot !== brand.toLowerCase()) {
      return { isSpoofing: true, resembles: brand, distance: 0 };
    }
  }
  return { isSpoofing: false };
}

function checkSuspiciousKeywords(url) {
  const lowerUrl = url.toLowerCase();
  return PHISHING_KEYWORDS.filter(kw => lowerUrl.includes(kw));
}

function checkSuspiciousTLD(hostname) {
  return SUSPICIOUS_TLDS.find(tld => hostname.endsWith(tld)) || null;
}

function checkExcessiveSubdomains(hostname) {
  return hostname.split(".").length > 4;
}

function checkIPAddress(hostname) {
  return /^(\d{1,3}\.){3}\d{1,3}$/.test(hostname);
}

function checkObfuscation(url) {
  const indicators = [];
  if ((url.match(/@/g) || []).length > 0) indicators.push("@ symbol in URL");
  if (url.includes("%00")) indicators.push("null byte encoding");
  if ((url.match(/https?:\/\//g) || []).length > 1) indicators.push("double protocol");
  if (url.includes("//") && url.indexOf("//") !== url.indexOf("://")) indicators.push("double slash redirect");
  // Homoglyph detection: common character substitutions
  if (/[а-яА-Я]/.test(url)) indicators.push("Cyrillic characters (possible homoglyph attack)");
  if (url.includes("%2F%2F") || url.includes("%3A%2F%2F")) indicators.push("URL-encoded scheme");
  return indicators;
}

function checkBlocklist(hostname) {
  return BLOCKLIST.some(blocked => hostname === blocked || hostname.endsWith("." + blocked));
}

function isTrustedDomain(hostname) {
  return TRUSTED_DOMAINS.some(t => hostname === t || hostname.endsWith("." + t));
}

/**
 * Calculate URL entropy (high entropy = more random = more suspicious)
 * Phishing URLs often have high entropy in the path/query
 */
function calculateEntropy(str) {
  const freq = {};
  for (const c of str) freq[c] = (freq[c] || 0) + 1;
  let entropy = 0;
  const len = str.length;
  for (const c in freq) {
    const p = freq[c] / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

// ─── Layer 1: Local Heuristic Analysis (synchronous, instant) ─────────────────

export function analyzeURLLocal(rawUrl) {
  const result = {
    url: rawUrl,
    riskLevel: "safe",
    riskScore: 0,
    warnings: [],
    details: {},
    layer: "heuristic"
  };

  let url;
  try {
    url = new URL(rawUrl);
  } catch {
    return { ...result, riskLevel: "unknown", warnings: ["Invalid URL format"] };
  }

  const hostname = url.hostname.toLowerCase();
  const fullUrl = rawUrl.toLowerCase();

  // Skip trusted domains early
  if (isTrustedDomain(hostname)) {
    result.details.trusted = true;
    return result;
  }

  if (checkBlocklist(hostname)) {
    result.riskScore += 90;
    result.warnings.push("⛔ Domain is on known malicious blocklist");
    result.details.blocklisted = true;
  }

  if (checkIPAddress(hostname)) {
    result.riskScore += 40;
    result.warnings.push("⚠ URL uses a raw IP address instead of a domain name");
    result.details.isIPAddress = true;
  }

  if (url.protocol !== "https:") {
    result.riskScore += 15;
    result.warnings.push("⚠ Connection is not encrypted (HTTP)");
    result.details.noHTTPS = true;
  }

  const spoofCheck = checkDomainSpoofing(hostname);
  if (spoofCheck.isSpoofing) {
    result.riskScore += 55;
    result.warnings.push(`⚠ Domain resembles "${spoofCheck.resembles}" — possible spoofing`);
    result.details.spoofing = spoofCheck;
  }

  const matchedKeywords = checkSuspiciousKeywords(fullUrl);
  if (matchedKeywords.length > 0) {
    result.riskScore += Math.min(matchedKeywords.length * 10, 30);
    result.warnings.push(`⚠ Suspicious keywords: ${matchedKeywords.join(", ")}`);
    result.details.suspiciousKeywords = matchedKeywords;
  }

  const suspiciousTLD = checkSuspiciousTLD(hostname);
  if (suspiciousTLD) {
    result.riskScore += 20;
    result.warnings.push(`⚠ Suspicious top-level domain: ${suspiciousTLD}`);
    result.details.suspiciousTLD = suspiciousTLD;
  }

  if (checkExcessiveSubdomains(hostname)) {
    result.riskScore += 15;
    result.warnings.push("⚠ Unusual number of subdomains detected");
    result.details.excessiveSubdomains = true;
  }

  const obfuscationIndicators = checkObfuscation(rawUrl);
  if (obfuscationIndicators.length > 0) {
    result.riskScore += 25;
    obfuscationIndicators.forEach(ind => result.warnings.push(`⚠ URL obfuscation: ${ind}`));
    result.details.obfuscation = obfuscationIndicators;
  }

  if (rawUrl.length > 200) {
    result.riskScore += 10;
    result.warnings.push("⚠ Unusually long URL (possible obfuscation)");
    result.details.longURL = rawUrl.length;
  }

  // URL entropy check on path + query
  const pathQuery = url.pathname + url.search;
  if (pathQuery.length > 20) {
    const entropy = calculateEntropy(pathQuery);
    if (entropy > 4.5) {
      result.riskScore += 10;
      result.warnings.push(`⚠ High URL entropy detected (${entropy.toFixed(2)}) — possibly obfuscated`);
      result.details.highEntropy = entropy;
    }
  }

  // Digit ratio in domain (paypa1, micros0ft)
  const domainDigits = (hostname.match(/\d/g) || []).length;
  const digitRatio = domainDigits / hostname.length;
  if (digitRatio > 0.3 && !checkIPAddress(hostname)) {
    result.riskScore += 15;
    result.warnings.push("⚠ Domain contains many digits — possible character substitution");
    result.details.highDigitRatio = digitRatio;
  }

  result.riskScore = Math.min(result.riskScore, 100);

  if (result.riskScore >= 80) result.riskLevel = "critical";
  else if (result.riskScore >= 55) result.riskLevel = "high";
  else if (result.riskScore >= 30) result.riskLevel = "medium";
  else if (result.riskScore >= 10) result.riskLevel = "low";
  else result.riskLevel = "safe";

  return result;
}

// ─── Layer 2: Google Safe Browsing (free API key required) ───────────────────

export async function checkGoogleSafeBrowsing(url, apiKey) {
  if (!apiKey) return null;

  try {
    const response = await fetch(`${GSB_API_BASE}?key=${apiKey}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        client: { clientId: "trustguard-pro", clientVersion: "2.0.0" },
        threatInfo: {
          threatTypes: ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
          platformTypes: ["ANY_PLATFORM"],
          threatEntryTypes: ["URL"],
          threatEntries: [{ url }]
        }
      }),
      signal: AbortSignal.timeout ? AbortSignal.timeout(3000) : undefined
    });

    if (!response.ok) return null;
    const data = await response.json();

    if (data.matches && data.matches.length > 0) {
      return {
        isThreat: true,
        threatType: data.matches[0].threatType,
        warning: `⛔ Google Safe Browsing: ${data.matches[0].threatType.replace(/_/g, " ")}`
      };
    }
    return { isThreat: false };
  } catch {
    return null; // Network error or timeout — skip gracefully
  }
}

// ─── Layer 3: RDAP Domain Age Check (no API key required, free) ───────────────

export async function checkDomainAge(hostname) {
  // Strip subdomains to get registrable domain
  const parts = hostname.split(".");
  const domain = parts.slice(-2).join(".");

  try {
    const response = await fetch(`https://rdap.org/domain/${domain}`, {
      signal: AbortSignal.timeout ? AbortSignal.timeout(4000) : undefined
    });

    if (!response.ok) return null;
    const data = await response.json();

    // Find registration date
    const events = data.events || [];
    const registration = events.find(e => e.eventAction === "registration");
    if (!registration?.eventDate) return null;

    const regDate = new Date(registration.eventDate);
    const ageInDays = (Date.now() - regDate.getTime()) / 86400000;

    return {
      domain,
      registeredDate: registration.eventDate,
      ageInDays: Math.round(ageInDays),
      isNew: ageInDays < 30,
      warning: ageInDays < 30
        ? `⚠ Domain is only ${Math.round(ageInDays)} days old — newly registered domains are high-risk`
        : null
    };
  } catch {
    return null;
  }
}

// ─── Layer 4: AbuseIPDB Check (1,000 free checks/day, key required) ──────────

export async function checkAbuseIPDB(ip, apiKey) {
  if (!apiKey || !ip) return null;

  try {
    const response = await fetch(`${ABUSEIPDB_API_BASE}?ipAddress=${ip}&maxAgeInDays=90&verbose`, {
      headers: { Key: apiKey, Accept: "application/json" },
      signal: AbortSignal.timeout ? AbortSignal.timeout(3000) : undefined
    });

    if (!response.ok) return null;
    const data = await response.json();
    const score = data.data?.abuseConfidenceScore || 0;

    return {
      ip,
      abuseScore: score,
      isAbusive: score > 50,
      totalReports: data.data?.totalReports || 0,
      warning: score > 50
        ? `🚨 IP ${ip} has abuse confidence score of ${score}% — known malicious`
        : null
    };
  } catch {
    return null;
  }
}

// ─── Main Export: Full layered analysis ───────────────────────────────────────

/**
 * Full URL analysis with configurable layers.
 * Pass `options.skipAPIs = true` for fast local-only analysis.
 */
export async function analyzeURL(rawUrl, options = {}) {
  const { skipAPIs = false, gsbApiKey = null, abuseipdbApiKey = null } = options;

  // Check cache
  const cached = analysisCache.get(rawUrl);
  if (cached && Date.now() - cached.timestamp < CACHE_TTL_MS) {
    return cached.result;
  }

  // Layer 1: Local heuristics (always run)
  const result = analyzeURLLocal(rawUrl);
  result.layers = { heuristic: true, safeBrowsing: false, rdap: false, abuseipdb: false };

  // If trusted or very low risk, skip API calls
  if (skipAPIs || result.details.trusted || result.riskScore < 15) {
    cacheResult(rawUrl, result);
    return result;
  }

  let url;
  try { url = new URL(rawUrl); } catch { return result; }
  const hostname = url.hostname.toLowerCase();

  // Run API checks in parallel for speed
  const apiChecks = [];

  // Layer 2: Google Safe Browsing
  if (gsbApiKey) {
    apiChecks.push(
      checkGoogleSafeBrowsing(rawUrl, gsbApiKey).then(gsb => {
        if (gsb?.isThreat) {
          result.riskScore = Math.min(result.riskScore + 90, 100);
          result.warnings.unshift(gsb.warning);
          result.riskLevel = "critical";
          result.layers.safeBrowsing = true;
        }
      })
    );
  }

  // Layer 3: RDAP domain age (run if moderate+ risk or unknown domain)
  if (result.riskScore >= 10) {
    apiChecks.push(
      checkDomainAge(hostname).then(rdap => {
        if (rdap?.isNew) {
          result.riskScore = Math.min(result.riskScore + 20, 100);
          result.warnings.push(rdap.warning);
          result.details.domainAge = rdap;
          result.layers.rdap = true;
        }
      })
    );
  }

  // Layer 4: AbuseIPDB for IP-based URLs
  if (abuseipdbApiKey && checkIPAddress(hostname)) {
    apiChecks.push(
      checkAbuseIPDB(hostname, abuseipdbApiKey).then(abuse => {
        if (abuse?.isAbusive) {
          result.riskScore = Math.min(result.riskScore + 40, 100);
          result.warnings.unshift(abuse.warning);
          result.details.abuseIPDB = abuse;
          result.layers.abuseipdb = true;
        }
      })
    );
  }

  // Wait for all API checks with global timeout
  try {
    await Promise.race([
      Promise.allSettled(apiChecks),
      new Promise(r => setTimeout(r, 5000)) // 5s max for all APIs
    ]);
  } catch { /* ignore */ }

  // Re-evaluate risk level after API enrichment
  result.riskScore = Math.min(result.riskScore, 100);
  if (result.riskScore >= 80) result.riskLevel = "critical";
  else if (result.riskScore >= 55) result.riskLevel = "high";
  else if (result.riskScore >= 30) result.riskLevel = "medium";
  else if (result.riskScore >= 10) result.riskLevel = "low";
  else result.riskLevel = "safe";

  cacheResult(rawUrl, result);
  return result;
}

function cacheResult(url, result) {
  analysisCache.set(url, { result, timestamp: Date.now() });
  // Limit cache size
  if (analysisCache.size > 100) {
    const firstKey = analysisCache.keys().next().value;
    analysisCache.delete(firstKey);
  }
}

// Synchronous version for backward-compat (heuristic only)
export function analyzeURLSync(rawUrl) {
  return analyzeURLLocal(rawUrl);
}

export function isURLSuspicious(url) {
  return analyzeURLLocal(url).riskScore >= 30;
}

export function getRiskSummary(analysisResult) {
  if (analysisResult.riskLevel === "safe") return "✅ Link appears safe";
  if (analysisResult.riskLevel === "low") return `⚠ Low risk (Score: ${analysisResult.riskScore})`;
  if (analysisResult.riskLevel === "medium") return `⚠ Medium risk — Proceed with caution (Score: ${analysisResult.riskScore})`;
  if (analysisResult.riskLevel === "high") return `🚨 High risk — Likely phishing (Score: ${analysisResult.riskScore})`;
  if (analysisResult.riskLevel === "critical") return `⛔ CRITICAL — Do NOT visit this site (Score: ${analysisResult.riskScore})`;
  return "Unknown risk level";
}
