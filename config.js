/**
 * TrustGuard Pro — API Key Configuration
 *
 * HOW TO USE:
 * 1. Paste your free API keys below (between the quotes)
 * 2. Save this file
 * 3. Go to chrome://extensions → find TrustGuard Pro → click the Refresh icon 🔄
 * 4. Keys are now active — no popup needed
 *
 * Leave a key as an empty string "" if you don't have it yet.
 * The extension works fine without keys — local heuristics still run.
 */

export const CONFIG = {

  // ── Google Safe Browsing API Key ──────────────────────────────────────────
  // Get it free at: https://console.cloud.google.com
  // Steps: New Project → APIs & Services → Library → "Safe Browsing API"
  //        → Enable → Credentials → Create API Key
  // Free quota: 10,000 requests/day — no billing required
  //
  // Paste your key between the quotes below:
  GOOGLE_SAFE_BROWSING_KEY: "AIzaSyAJ4BKhI8RqooLxhuJSR5fHs01qheiGzMA",

  // ── AbuseIPDB API Key ─────────────────────────────────────────────────────
  // Get it free at: https://www.abuseipdb.com/register
  // Steps: Register → verify email → Account → API → Create Key
  // Free quota: 1,000 requests/day
  //
  // Paste your key between the quotes below:
  ABUSEIPDB_KEY: "38969edaa1d4e3a7cc47d27facade11c3345ecfa926de2d44dd6e866245f0e2987ba973b895f8898",

  // ── Analysis Settings ─────────────────────────────────────────────────────

  // Minimum local heuristic score before calling external APIs
  // (Keeps your free quota from being used on obviously safe URLs)
  API_CALL_THRESHOLD: 10,

  // How long (minutes) to cache a URL's analysis result
  // Prevents re-querying APIs for the same URL repeatedly
  CACHE_TTL_MINUTES: 10,

  // Maximum milliseconds to wait for any single API response
  // If API is slow, analysis falls back to local heuristics only
  API_TIMEOUT_MS: 4000,

};
