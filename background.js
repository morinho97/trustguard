/**
 * TrustGuard - Background Service Worker v2.0 (Manifest V3)
 *
 * Central hub for:
 * - Web request interception and analysis
 * - Download monitoring
 * - Cookie monitoring (metadata only)
 * - Tab lifecycle management
 * - Cross-component messaging
 * - Notification dispatch
 * - Extension mode: web | email
 */

import { recordRequest, initTabTracking, clearTabTracking, generateNetworkReport } from "./utils/networkMonitor.js";
import { analyzeDownload, formatDownloadAlert, logDownload } from "./utils/downloadMonitor.js";
import { analyzeURL, analyzeURLSync, checkGoogleSafeBrowsing, checkDomainAge } from "./utils/urlAnalyzer.js";
import { captureVisibleTab, runSnippetAnalysis } from "./utils/snippetScanner.js";
import { analyzeCookieChange, generateCookieReport, getCookieLogForDomain, purgeStaleCookieLogs } from "./utils/cookieMonitor.js";
import { analyzeEmail } from "./utils/emailAnalyzer.js";
import { CONFIG } from "./config.js";

// ─── Extension State ──────────────────────────────────────────────────────────
let extensionEnabled = true;
let activeMode = "active_tab";     // "active_tab" | "screen_monitoring" | "snippet_scan"
let appMode = "web";               // "web" | "email"

// API keys — seeded from config.js, can also be overridden via the popup UI
let apiKeys = {
  gsb:       CONFIG.GOOGLE_SAFE_BROWSING_KEY || null,
  abuseipdb: CONFIG.ABUSEIPDB_KEY            || null
};

const tabMetadata = {};

// ─── Icon State Management ────────────────────────────────────────────────────

function updateIcon(enabled) {
  // Use badge color + text to signal on/off state
  // (Real icon swap would require separate icon files for on/off)
  if (enabled) {
    chrome.action.setBadgeText({ text: "ON" });
    chrome.action.setBadgeBackgroundColor({ color: "#22c55e" }); // Green
    chrome.action.setTitle({ title: "TrustGuard Pro — Protection ACTIVE" });
  } else {
    chrome.action.setBadgeText({ text: "OFF" });
    chrome.action.setBadgeBackgroundColor({ color: "#ef4444" }); // Red
    chrome.action.setTitle({ title: "TrustGuard Pro — Protection DISABLED" });
  }
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

function sendNotification(id, title, message, iconUrl = "icons/icon48.png") {
  chrome.notifications.create(id || `tg_${Date.now()}`, {
    type: "basic",
    iconUrl,
    title,
    message
  });
}

function messageTab(tabId, payload) {
  chrome.tabs.sendMessage(tabId, payload).catch(() => {});
}

function notifyPopup(payload) {
  chrome.runtime.sendMessage(payload).catch(() => {});
}

// ─── Tab Lifecycle ────────────────────────────────────────────────────────────

chrome.tabs.onCreated.addListener((tab) => {
  tabMetadata[tab.id] = { url: tab.url || "", enabled: true, alertCount: 0 };
  initTabTracking(tab.id);
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === "loading") {
    initTabTracking(tabId);
    tabMetadata[tabId] = { url: tab.url || "", enabled: true, alertCount: 0 };

    if (tab.url && extensionEnabled) {
      const analysis = analyzeURLSync(tab.url);
      if (analysis.riskScore >= 30) {
        setTimeout(() => {
          messageTab(tabId, {
            type: "URL_RISK_ALERT",
            analysis,
            riskLevel: analysis.riskLevel,
            warnings: analysis.warnings
          });
        }, 1500);
      }

      // If in email mode and page looks like a webmail client, notify content script
      if (appMode === "email") {
        const emailProviders = ["mail.google.com", "outlook.live.com", "outlook.office.com",
          "mail.yahoo.com", "protonmail.com", "app.fastmail.com", "mail.zoho.com"];
        try {
          const hostname = new URL(tab.url).hostname;
          if (emailProviders.some(p => hostname.includes(p))) {
            setTimeout(() => messageTab(tabId, { type: "ENTER_EMAIL_MODE" }), 2000);
          }
        } catch { /* ignore */ }
      }
    }
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  clearTabTracking(tabId);
  delete tabMetadata[tabId];
});

// ─── Web Request Monitoring ───────────────────────────────────────────────────

chrome.webRequest.onBeforeRequest.addListener(
  (details) => {
    if (!extensionEnabled) return;
    const { tabId, url, type, initiator } = details;
    if (tabId < 0) return;

    const analysis = recordRequest(tabId, url, type, initiator || "");

    if (analysis.flags.includes("suspicious_pattern")) {
      const meta = tabMetadata[tabId] || {};
      meta.alertCount = (meta.alertCount || 0) + 1;

      sendNotification(
        `tg_netreq_${tabId}`,
        "TrustGuard: Suspicious Request",
        `⚠ Suspicious outbound request detected\n${url.substring(0, 80)}...`
      );

      notifyPopup({ type: "NETWORK_ALERT", tabId, url, flags: analysis.flags });
    }
  },
  { urls: ["<all_urls>"] },
  ["requestBody"]
);

chrome.webRequest.onResponseStarted.addListener(
  (details) => {
    if (!extensionEnabled) return;
    const { tabId, url, responseHeaders } = details;
    if (tabId < 0 || !responseHeaders) return;

    const suspiciousHeaders = responseHeaders.filter(h => {
      const name = h.name.toLowerCase();
      return name.includes("x-exfil") || name.includes("x-steal") || name.includes("x-harvest");
    });

    if (suspiciousHeaders.length > 0) {
      sendNotification(
        `tg_resp_${tabId}`,
        "TrustGuard: Suspicious Response Headers",
        `⚠ Suspicious HTTP headers from: ${url}`
      );
    }
  },
  { urls: ["<all_urls>"] },
  ["responseHeaders"]
);

// ─── Cookie Monitoring ────────────────────────────────────────────────────────

chrome.cookies.onChanged.addListener((changeInfo) => {
  if (!extensionEnabled) return;

  const analysis = analyzeCookieChange(changeInfo);

  // Alert on high-risk cookie events
  if (analysis.riskLevel === "high" && !changeInfo.removed) {
    sendNotification(
      `tg_cookie_${Date.now()}`,
      "TrustGuard: Suspicious Cookie",
      `⚠ ${analysis.flags.join(", ")}: ${analysis.name} on ${analysis.domain}`
    );

    notifyPopup({
      type: "COOKIE_ALERT",
      cookieMeta: analysis
    });
  }

  // Also forward to popup for live cookie panel
  notifyPopup({
    type: "COOKIE_CHANGE",
    cookieMeta: analysis
  });
});

// ─── Download Monitoring ──────────────────────────────────────────────────────

chrome.downloads.onCreated.addListener((downloadItem) => {
  if (!extensionEnabled) return;

  const analysis = analyzeDownload(downloadItem);
  logDownload(analysis);

  if (analysis.riskScore >= 30) {
    const alert = formatDownloadAlert(analysis);
    sendNotification(`tg_dl_${downloadItem.id}`, alert.title, alert.message);

    if (analysis.shouldBlock) {
      chrome.downloads.pause(downloadItem.id, () => {
        sendNotification(
          `tg_dl_paused_${downloadItem.id}`,
          "TrustGuard: Download Paused",
          "🚨 A dangerous download was automatically paused."
        );
      });
    }

    notifyPopup({ type: "DOWNLOAD_ALERT", analysis, alert });
  }
});

// ─── Alarm: Purge stale cookie logs daily ────────────────────────────────────

chrome.alarms.create("purgeCookieLogs", { periodInMinutes: 60 * 24 });
chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === "purgeCookieLogs") purgeStaleCookieLogs();
});

// ─── Message Handler ──────────────────────────────────────────────────────────

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  const tabId = sender.tab?.id;

  switch (message.type) {

    case "ANALYZE_URL": {
      // Use async analysis if APIs are configured, else sync heuristic
      const hasAPIs = apiKeys.gsb || apiKeys.abuseipdb;
      if (hasAPIs) {
        analyzeURL(message.url, {
          gsbApiKey: apiKeys.gsb,
          abuseipdbApiKey: apiKeys.abuseipdb
        }).then(analysis => sendResponse({ analysis }));
        return true;
      } else {
        const analysis = analyzeURLSync(message.url);
        sendResponse({ analysis });
      }
      break;
    }

    case "ANALYZE_EMAIL": {
      const result = analyzeEmail(message.emailData);
      sendResponse({ result });
      break;
    }

    case "GET_NETWORK_REPORT": {
      const report = generateNetworkReport(message.tabId || tabId);
      sendResponse({ report });
      break;
    }

    case "GET_COOKIE_REPORT": {
      const report = generateCookieReport(message.domain);
      sendResponse({ report });
      break;
    }

    case "GET_COOKIE_LOG": {
      const log = getCookieLogForDomain(message.domain);
      sendResponse({ log });
      break;
    }

    case "GET_STATE": {
      sendResponse({ extensionEnabled, activeMode, appMode, apiKeys: { gsb: !!apiKeys.gsb, abuseipdb: !!apiKeys.abuseipdb } });
      break;
    }

    case "SET_ENABLED": {
      extensionEnabled = message.enabled;
      chrome.storage.local.set({ extensionEnabled });
      updateIcon(extensionEnabled);
      sendResponse({ ok: true });
      break;
    }

    case "SET_MODE": {
      activeMode = message.mode;
      chrome.storage.local.set({ activeMode });
      if (activeMode === "snippet_scan" && message.tabId) {
        messageTab(message.tabId, { type: "ENTER_SNIPPET_MODE" });
      }
      sendResponse({ ok: true, mode: activeMode });
      break;
    }

    case "SET_APP_MODE": {
      appMode = message.appMode; // "web" | "email"
      chrome.storage.local.set({ appMode });

      if (appMode === "email" && message.tabId) {
        messageTab(message.tabId, { type: "ENTER_EMAIL_MODE" });
      } else if (appMode === "web" && message.tabId) {
        messageTab(message.tabId, { type: "EXIT_EMAIL_MODE" });
      }

      sendResponse({ ok: true, appMode });
      break;
    }

    case "SET_API_KEYS": {
      apiKeys = { ...apiKeys, ...message.keys };
      // Store encrypted (base64 encode — not real encryption, but obscures from casual inspection)
      const stored = {};
      if (message.keys.gsb) stored.gsb_key = btoa(message.keys.gsb);
      if (message.keys.abuseipdb) stored.abuseipdb_key = btoa(message.keys.abuseipdb);
      chrome.storage.local.set(stored);
      sendResponse({ ok: true });
      break;
    }

    case "CAPTURE_SNIPPET": {
      chrome.windows.getCurrent(win => {
        captureVisibleTab(win.id)
          .then(dataUrl => {
            messageTab(message.tabId, { type: "SHOW_SNIPPET_SELECTOR", screenshotDataUrl: dataUrl });
            sendResponse({ ok: true });
          })
          .catch(err => sendResponse({ ok: false, error: err.message }));
      });
      return true;
    }

    case "ANALYZE_SNIPPET": {
      runSnippetAnalysis(message.imageDataUrl)
        .then(result => {
          sendResponse({ result });
          notifyPopup({ type: "SNIPPET_RESULT", result });
        })
        .catch(err => sendResponse({ error: err.message }));
      return true;
    }

    case "SCREEN_MONITOR_RESULT": {
      notifyPopup({ type: "SCREEN_MONITOR_RESULT", images: message.images });
      sendResponse({ ok: true });
      break;
    }

    case "PLAY_SOUND": {
      // Sound is played by content script or popup — background just relays
      sendResponse({ ok: true });
      break;
    }

    default:
      sendResponse({ error: "Unknown message type" });
  }

  return true;
});

// ─── Restore State on Startup ─────────────────────────────────────────────────

chrome.runtime.onStartup.addListener(() => {
  chrome.storage.local.get(["extensionEnabled", "activeMode", "appMode", "gsb_key", "abuseipdb_key"], result => {
    if (result.extensionEnabled !== undefined) extensionEnabled = result.extensionEnabled;
    if (result.activeMode) activeMode = result.activeMode;
    if (result.appMode) appMode = result.appMode;
    if (result.gsb_key) apiKeys.gsb = atob(result.gsb_key);
    if (result.abuseipdb_key) apiKeys.abuseipdb = atob(result.abuseipdb_key);
    updateIcon(extensionEnabled);
  });
});

chrome.runtime.onInstalled.addListener(() => {
  chrome.storage.local.set({ extensionEnabled: true, activeMode: "active_tab", appMode: "web" });
  updateIcon(true);
  console.log("TrustGuard Pro v2.0 installed.");
});
