/**
 * TrustGuard Pro - Popup Controller v2.0
 */

(function () {
  "use strict";

  // ─── DOM References ──────────────────────────────────────────────────────────
  const powerBtn = document.getElementById("powerBtn");
  const riskLabel = document.getElementById("riskLabel");
  const riskUrl = document.getElementById("riskUrl");
  const riskDesc = document.getElementById("riskDesc");
  const scoreNum = document.getElementById("scoreNum");
  const ringFill = document.getElementById("ringFill");
  const networkList = document.getElementById("networkList");
  const warningsPanel = document.getElementById("warningsPanel");
  const scanResult = document.getElementById("scanResult");
  const statRequests = document.getElementById("statRequests");
  const statTrackers = document.getElementById("statTrackers");
  const statSuspicious = document.getElementById("statSuspicious");
  const statCookies = document.getElementById("statCookies");
  const statusText = document.getElementById("statusText");
  const statusPulse = document.getElementById("statusPulse");
  const emailBanner = document.getElementById("emailBanner");
  const modeWebBtn = document.getElementById("modeWeb");
  const modeEmailBtn = document.getElementById("modeEmail");
  const cookieList = document.getElementById("cookieList");
  const cookieRiskSummary = document.getElementById("cookieRiskSummary");

  // ─── State ───────────────────────────────────────────────────────────────────
  let currentTabId = null;
  let currentTabUrl = "";
  let extensionEnabled = true;
  let activeMode = "active_tab";
  let appMode = "web";
  let networkReport = null;
  let pageAnalysis = null;
  let refreshInterval = null;
  let cookieLog = [];

  // ─── Risk Config (Safety Score: 100 = safest, 0 = riskiest) ─────────────────
  const RISK_CONFIG = {
    safe:     { color: "#10b981", label: "✅ Page is Safe",               desc: "No threats detected" },
    low:      { color: "#84cc16", label: "⚠ Low Risk",                    desc: "Minor concerns detected" },
    medium:   { color: "#f59e0b", label: "⚠ Medium Risk — Use Caution",   desc: "Proceed carefully" },
    high:     { color: "#ef4444", label: "🚨 High Risk — Likely Phishing", desc: "Avoid interacting with this page" },
    critical: { color: "#dc2626", label: "⛔ CRITICAL THREAT",             desc: "Leave this page immediately" },
    unknown:  { color: "#64748b", label: "🔍 Analyzing...",                desc: "" }
  };

  // ─── Helpers ─────────────────────────────────────────────────────────────────

  function sendBg(message) {
    return new Promise(resolve => {
      chrome.runtime.sendMessage(message, response => {
        resolve(chrome.runtime.lastError ? null : response);
      });
    });
  }

  function sendToTab(tabId, message) {
    return new Promise(resolve => {
      chrome.tabs.sendMessage(tabId, message, response => resolve(response || null));
    });
  }

  function esc(str) {
    return (str || "").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");
  }

  // ─── Safety Score Ring (100 = safe, 0 = critical) ────────────────────────────

  function updateScoreRing(riskScore, riskLevel) {
    const safetyScore = 100 - (riskScore || 0);
    const cfg = RISK_CONFIG[riskLevel] || RISK_CONFIG.unknown;
    const circumference = 138.2; // 2π × 22
    const offset = circumference * (1 - safetyScore / 100);

    scoreNum.textContent = safetyScore;
    scoreNum.style.color = cfg.color;
    ringFill.style.stroke = cfg.color;
    ringFill.style.strokeDashoffset = offset;

    riskLabel.textContent = cfg.label;
    riskLabel.style.color = cfg.color;
    riskDesc.textContent = `Safety Score: ${safetyScore}/100 — ${cfg.desc}`;
    riskDesc.style.color = safetyScore > 60 ? "#64748b" : cfg.color;
  }

  // ─── Initialize ───────────────────────────────────────────────────────────────

  async function init() {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab) return;

    currentTabId = tab.id;
    currentTabUrl = tab.url || "";

    try {
      const parsed = new URL(currentTabUrl);
      riskUrl.textContent = parsed.hostname + parsed.pathname.substring(0, 28);
    } catch {
      riskUrl.textContent = currentTabUrl.substring(0, 45);
    }

    const state = await sendBg({ type: "GET_STATE" });
    if (state) {
      extensionEnabled = state.extensionEnabled;
      activeMode = state.activeMode;
      appMode = state.appMode || "web";
      updateApiKeyStatus(state.apiKeys);
    }

    updatePowerButton();
    updateModeButtons();
    updateAppModeUI();

    await analyzeCurrentPage();
    await refreshNetworkReport();
    await refreshCookieData();

    refreshInterval = setInterval(async () => {
      await refreshNetworkReport();
      await refreshCookieData();
    }, 3000);
  }

  // ─── Page Analysis ────────────────────────────────────────────────────────────

  async function analyzeCurrentPage() {
    if (!currentTabUrl || currentTabUrl.startsWith("chrome://")) {
      riskLabel.textContent = "🔒 Browser internal page";
      riskUrl.textContent = currentTabUrl;
      return;
    }

    const response = await sendBg({ type: "ANALYZE_URL", url: currentTabUrl });
    if (!response?.analysis) return;

    pageAnalysis = response.analysis;
    updateScoreRing(pageAnalysis.riskScore, pageAnalysis.riskLevel);
    updateWarningsPanel(pageAnalysis);
    updateScanTab(pageAnalysis);
  }

  function updateWarningsPanel(analysis) {
    if (!analysis.warnings?.length) {
      warningsPanel.innerHTML = '<div class="empty-state">✅ No warnings for this page</div>';
      return;
    }

    const cls = (lvl) => ["critical","high"].includes(lvl) ? "high" : lvl === "medium" ? "medium" : "low";

    warningsPanel.innerHTML = analysis.warnings.map(w => `
      <div class="warning-item ${cls(analysis.riskLevel)}">
        <span class="warning-icon">⚠</span>
        <span class="warning-text">${esc(w)}</span>
      </div>
    `).join("");
  }

  function updateScanTab(analysis) {
    const safetyScore = 100 - analysis.riskScore;
    const cfg = RISK_CONFIG[analysis.riskLevel] || RISK_CONFIG.unknown;
    const layers = analysis.layers
      ? Object.entries(analysis.layers).filter(([,v])=>v).map(([k])=>`<span style="background:rgba(59,130,246,0.1);padding:1px 5px;border-radius:3px;font-size:8px;margin-right:3px">${k}</span>`).join("")
      : "";

    const warnings = analysis.warnings.map(w =>
      `<div style="margin-top:3px;color:var(--text-2)">• ${esc(w)}</div>`
    ).join("");

    scanResult.innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:7px">
        <span style="font-size:11px;font-weight:700;color:${cfg.color}">${analysis.riskLevel.toUpperCase()}</span>
        <span style="font-family:var(--font-mono);font-size:11px;color:${cfg.color}">Safety: ${safetyScore}/100</span>
      </div>
      <div class="score-bar">
        <div class="score-fill" style="width:${safetyScore}%;background:${cfg.color}"></div>
      </div>
      ${layers ? `<div style="margin:5px 0">${layers}</div>` : ""}
      ${warnings || '<div style="color:var(--text-3);margin-top:4px">No specific threats detected</div>'}
    `;
  }

  // ─── Network Report ───────────────────────────────────────────────────────────

  async function refreshNetworkReport() {
    if (!currentTabId) return;
    const response = await sendBg({ type: "GET_NETWORK_REPORT", tabId: currentTabId });
    if (!response?.report) return;
    networkReport = response.report;

    statRequests.textContent = networkReport.totalRequests || 0;

    const tc = networkReport.trackerCount || 0;
    statTrackers.textContent = tc;
    statTrackers.className = "stat-value" + (tc >= 5 ? " danger" : tc >= 2 ? " warn" : "");

    const sc = (networkReport.suspiciousRequests || []).length;
    statSuspicious.textContent = sc;
    statSuspicious.className = "stat-value" + (sc > 0 ? " danger" : "");

    renderNetworkList(networkReport);
  }

  function renderNetworkList(report) {
    if (!report || report.totalRequests === 0) {
      networkList.innerHTML = '<div class="empty-state">No requests captured yet</div>';
      return;
    }

    const items = [];
    (report.trackers || []).slice(0, 5).forEach(d => items.push({ icon: "📡", url: d, badge: "tracker", cls: "tracker" }));
    (report.suspiciousRequests || []).slice(0, 3).forEach(r => items.push({ icon: "🚨", url: r.url, badge: "suspicious", cls: "suspicious" }));
    const rem = 8 - items.length;
    (report.externalDomains || []).slice(0, rem).forEach(d => {
      if (!report.trackers?.includes(d)) items.push({ icon: "🌐", url: d, badge: "external", cls: "external" });
    });

    if (!items.length) {
      networkList.innerHTML = `<div class="empty-state">✅ ${report.totalRequests} requests — no issues</div>`;
      return;
    }

    networkList.innerHTML = items.map(item => `
      <div class="network-item">
        <span class="net-icon">${item.icon}</span>
        <span class="net-url" title="${esc(item.url)}">${esc(shorten(item.url))}</span>
        <span class="net-badge ${item.cls}">${item.badge}</span>
      </div>
    `).join("");
  }

  // ─── Cookie Data ──────────────────────────────────────────────────────────────

  async function refreshCookieData() {
    if (!currentTabUrl) return;
    let domain = "";
    try { domain = new URL(currentTabUrl).hostname; } catch { return; }

    const response = await sendBg({ type: "GET_COOKIE_REPORT", domain });
    if (!response?.report) return;

    const report = response.report;
    statCookies.textContent = report.totalCookies;
    statCookies.className = "stat-value" + (report.riskScore >= 30 ? " danger" : report.riskScore >= 10 ? " warn" : " safe");

    renderCookiePanel(response.report);
  }

  function renderCookiePanel(report) {
    if (!report || report.totalCookies === 0) {
      cookieList.innerHTML = '<div class="empty-state">No cookies detected</div>';
      cookieRiskSummary.innerHTML = "";
      return;
    }

    const entries = report.recentEntries || [];
    if (!entries.length) {
      cookieList.innerHTML = '<div class="empty-state">No recent cookie activity</div>';
    } else {
      const flagClass = (flags) => {
        if (flags.includes("auth_insecure") || flags.includes("supercookie")) return "risky";
        if (flags.includes("auth")) return "auth";
        if (flags.includes("tracking")) return "tracking";
        return "";
      };
      const flagLabel = (flags) => {
        if (flags.includes("auth_insecure")) return "⚠ insecure auth";
        if (flags.includes("auth_accessible_js")) return "⚠ js-readable auth";
        if (flags.includes("supercookie")) return "🕸 supercookie";
        if (flags.includes("auth")) return "🔑 auth";
        if (flags.includes("tracking")) return "🔍 tracking";
        return "•";
      };

      cookieList.innerHTML = entries.map(e => `
        <div class="cookie-item">
          <span class="cookie-name" title="${esc(e.domain)}">${esc(e.name)}</span>
          ${e.flags.length ? `<span class="cookie-flag ${flagClass(e.flags)}">${flagLabel(e.flags)}</span>` : ""}
          ${e.removed ? `<span style="font-size:8px;color:var(--text-3)">deleted</span>` : ""}
        </div>
      `).join("");
    }

    // Cookie risk summary
    const warnings = report.warnings || [];
    cookieRiskSummary.innerHTML = warnings.length
      ? warnings.map(w => `<div style="margin-bottom:3px">${esc(w)}</div>`).join("")
      : `<div style="color:var(--text-3)">✅ No suspicious cookie behavior detected</div>`;
  }

  // ─── UI Controls ─────────────────────────────────────────────────────────────

  function updatePowerButton() {
    if (extensionEnabled) {
      powerBtn.classList.add("active");
      statusText.textContent = "Monitoring active";
      statusPulse.style.background = "var(--safe)";
    } else {
      powerBtn.classList.remove("active");
      statusText.textContent = "Protection disabled";
      statusPulse.style.background = "var(--danger)";
    }
  }

  function updateModeButtons() {
    document.querySelectorAll(".mode-btn").forEach(btn => {
      btn.classList.toggle("active", btn.dataset.mode === activeMode);
    });
  }

  function updateAppModeUI() {
    const isEmail = appMode === "email";
    modeWebBtn.classList.toggle("active", !isEmail);
    modeEmailBtn.classList.toggle("active", isEmail);
    emailBanner.classList.toggle("active", isEmail);
  }

  function updateApiKeyStatus(apiKeys) {
    if (!apiKeys) return;
    const gsbDot = document.getElementById("gsbDot");
    const gsbStatus = document.getElementById("gsbStatus");
    const abuseDot = document.getElementById("abuseDot");
    const abuseStatus = document.getElementById("abuseStatus");

    if (apiKeys.gsb) {
      gsbDot.className = "api-dot connected";
      gsbStatus.textContent = "Connected — Safe Browsing active";
      gsbStatus.style.color = "var(--safe)";
    } else {
      gsbDot.className = "api-dot disconnected";
      gsbStatus.textContent = "Not configured — heuristics only";
    }

    if (apiKeys.abuseipdb) {
      abuseDot.className = "api-dot connected";
      abuseStatus.textContent = "Connected — IP reputation active";
      abuseStatus.style.color = "var(--safe)";
    } else {
      abuseDot.className = "api-dot disconnected";
      abuseStatus.textContent = "Not configured";
    }
  }

  // ─── Event Listeners ──────────────────────────────────────────────────────────

  // Power toggle
  powerBtn.addEventListener("click", async () => {
    extensionEnabled = !extensionEnabled;
    await sendBg({ type: "SET_ENABLED", enabled: extensionEnabled });
    updatePowerButton();
    // Play sound via content script
    if (currentTabId) sendToTab(currentTabId, { type: "PLAY_SOUND", enabled: extensionEnabled });
  });

  // App mode toggle
  modeWebBtn.addEventListener("click", async () => {
    appMode = "web";
    await sendBg({ type: "SET_APP_MODE", appMode: "web", tabId: currentTabId });
    updateAppModeUI();
  });

  modeEmailBtn.addEventListener("click", async () => {
    appMode = "email";
    await sendBg({ type: "SET_APP_MODE", appMode: "email", tabId: currentTabId });
    updateAppModeUI();
  });

  // Protection mode
  document.querySelectorAll(".mode-btn").forEach(btn => {
    btn.addEventListener("click", async () => {
      activeMode = btn.dataset.mode;
      await sendBg({ type: "SET_MODE", mode: activeMode, tabId: currentTabId });
      updateModeButtons();
    });
  });

  // Tab switching
  document.querySelectorAll(".tab").forEach(tab => {
    tab.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach(t => t.classList.remove("active"));
      document.querySelectorAll(".tab-content").forEach(tc => tc.classList.remove("active"));
      tab.classList.add("active");
      document.getElementById(`tab-${tab.dataset.tab}`)?.classList.add("active");
    });
  });

  // Scan page
  document.getElementById("btnScanPage").addEventListener("click", async () => {
    const btn = document.getElementById("btnScanPage");
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span>Scanning...';

    // Switch to scan tab
    document.querySelectorAll(".tab").forEach(t => t.classList.remove("active"));
    document.querySelectorAll(".tab-content").forEach(tc => tc.classList.remove("active"));
    document.querySelector('[data-tab="scan"]').classList.add("active");
    document.getElementById("tab-scan").classList.add("active");

    scanResult.innerHTML = '<span class="spinner"></span> Analyzing page security...';

    await analyzeCurrentPage();
    await refreshNetworkReport();

    btn.disabled = false;
    btn.innerHTML = "🔍 Scan Page";
  });

  // Snippet scan
  document.getElementById("btnSnippet").addEventListener("click", async () => {
    const btn = document.getElementById("btnSnippet");
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span>Capturing...';

    const response = await sendBg({ type: "CAPTURE_SNIPPET", tabId: currentTabId });
    btn.disabled = false;
    btn.innerHTML = "✂ Snippet Scan";

    if (response?.ok) {
      window.close();
    } else {
      scanResult.textContent = "❌ Failed: " + (response?.error || "Unknown error");
    }
  });

  // Screen monitor
  document.getElementById("btnScreenMonitor").addEventListener("click", async () => {
    const btn = document.getElementById("btnScreenMonitor");
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span>Scanning...';

    await sendToTab(currentTabId, { type: "RUN_SCREEN_MONITOR" });

    setTimeout(() => {
      btn.disabled = false;
      btn.innerHTML = "🖥 Media Monitor";
      scanResult.innerHTML = `
        <div style="color:var(--safe);font-weight:600;margin-bottom:4px">✅ Media Scan Complete</div>
        <div style="color:var(--text-2)">Visible images and videos have been analyzed.</div>
      `;
    }, 1500);
  });

  // Clear data
  document.getElementById("btnClearData").addEventListener("click", () => {
    statRequests.textContent = "0";
    statTrackers.textContent = "0";
    statSuspicious.textContent = "0";
    statCookies.textContent = "0";
    networkList.innerHTML = '<div class="empty-state">Data cleared</div>';
    cookieList.innerHTML = '<div class="empty-state">Data cleared</div>';
    warningsPanel.innerHTML = '<div class="empty-state">No warnings</div>';
    scanResult.innerHTML = '<div style="color:var(--text-3)">Run a scan to see results.</div>';
  });

  // API Key saves
  document.getElementById("saveGsbKey").addEventListener("click", async () => {
    const key = document.getElementById("gsbKeyInput").value.trim();
    if (!key) return;
    await sendBg({ type: "SET_API_KEYS", keys: { gsb: key } });
    document.getElementById("gsbDot").className = "api-dot connected";
    document.getElementById("gsbStatus").textContent = "Connected — Safe Browsing active";
    document.getElementById("gsbStatus").style.color = "var(--safe)";
    document.getElementById("gsbKeyInput").value = "";
  });

  document.getElementById("saveAbuseKey").addEventListener("click", async () => {
    const key = document.getElementById("abuseKeyInput").value.trim();
    if (!key) return;
    await sendBg({ type: "SET_API_KEYS", keys: { abuseipdb: key } });
    document.getElementById("abuseDot").className = "api-dot connected";
    document.getElementById("abuseStatus").textContent = "Connected — IP reputation active";
    document.getElementById("abuseStatus").style.color = "var(--safe)";
    document.getElementById("abuseKeyInput").value = "";
  });

  // ─── Real-time Updates from Background ────────────────────────────────────────

  chrome.runtime.onMessage.addListener((message) => {
    if (message.type === "NETWORK_ALERT" || message.type === "DOWNLOAD_ALERT") {
      refreshNetworkReport();
    }

    if (message.type === "COOKIE_ALERT" || message.type === "COOKIE_CHANGE") {
      refreshCookieData();
    }

    if (message.type === "SNIPPET_RESULT") {
      const result = message.result;
      const ai = result.aiDetection;
      const isAI = ai?.isAIGenerated;
      scanResult.innerHTML = `
        <div style="color:${isAI ? "var(--danger)" : "var(--safe)"};font-weight:700;margin-bottom:6px">
          ${isAI ? "🤖 AI-Generated Media Detected" : "✅ Authentic Media"}
        </div>
        <div style="color:var(--text-2)">Confidence: ${Math.round((ai?.confidence || 0) * 100)}%</div>
        <div style="color:var(--text-3);margin-top:3px">${esc(ai?.label || "")}</div>
        ${(ai?.details || []).map(d => `<div style="color:var(--text-3);font-size:9px">• ${esc(d)}</div>`).join("")}
        <div style="color:var(--text-3);font-size:9px;margin-top:5px">${esc(ai?.note || "")}</div>
      `;
    }
  });

  // ─── Utilities ────────────────────────────────────────────────────────────────

  function shorten(url) {
    return url.length <= 42 ? url : url.substring(0, 20) + "…" + url.substring(url.length - 14);
  }

  window.addEventListener("unload", () => {
    if (refreshInterval) clearInterval(refreshInterval);
  });

  // ─── Boot ────────────────────────────────────────────────────────────────────
  init();

})();
