/**
 * TrustGuard - Content Script v2.0
 *
 * - Hover URL analyzer (tooltip on anchor links)
 * - Email mode: hover tooltips on email senders/subjects in webmail
 * - In-page risk banners
 * - Snippet region selection UI
 * - Screen monitoring
 * - Form submission monitoring
 * - Cookie alert banner
 */

(function () {
  "use strict";

  // ─── State ──────────────────────────────────────────────────────────────────
  let tooltipEl = null;
  let snippetOverlayEl = null;
  let isSnippetMode = false;
  let isEmailMode = false;
  let hoverDebounce = null;

  // ─── Sound: activation / deactivation ────────────────────────────────────────
  // Played via Web Audio API (no file required)
  function playActivationSound(enabled) {
    try {
      const ctx = new (window.AudioContext || window.webkitAudioContext)();
      if (enabled) {
        // Rising two-tone chord (safe/on)
        [440, 660, 880].forEach((freq, i) => {
          const osc = ctx.createOscillator();
          const gain = ctx.createGain();
          osc.connect(gain);
          gain.connect(ctx.destination);
          osc.type = "sine";
          osc.frequency.value = freq;
          gain.gain.setValueAtTime(0.15, ctx.currentTime + i * 0.06);
          gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + i * 0.06 + 0.3);
          osc.start(ctx.currentTime + i * 0.06);
          osc.stop(ctx.currentTime + i * 0.06 + 0.3);
        });
      } else {
        // Falling tone (off/disabled)
        [440, 330].forEach((freq, i) => {
          const osc = ctx.createOscillator();
          const gain = ctx.createGain();
          osc.connect(gain);
          gain.connect(ctx.destination);
          osc.type = "sine";
          osc.frequency.value = freq;
          gain.gain.setValueAtTime(0.15, ctx.currentTime + i * 0.1);
          gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + i * 0.1 + 0.25);
          osc.start(ctx.currentTime + i * 0.1);
          osc.stop(ctx.currentTime + i * 0.1 + 0.25);
        });
      }
    } catch { /* Audio not available */ }
  }

  // ─── Tooltip ─────────────────────────────────────────────────────────────────

  function getTooltip() {
    if (!tooltipEl) {
      tooltipEl = document.createElement("div");
      tooltipEl.id = "tg-tooltip";
      tooltipEl.style.cssText = `
        position:fixed;z-index:2147483647;max-width:340px;padding:12px 16px;
        border-radius:10px;font-family:'Segoe UI',system-ui,sans-serif;
        font-size:12px;line-height:1.6;box-shadow:0 6px 28px rgba(0,0,0,0.45);
        pointer-events:none;transition:opacity 0.15s ease;opacity:0;
        word-break:break-all;backdrop-filter:blur(6px);
      `;
      document.body.appendChild(tooltipEl);
    }
    return tooltipEl;
  }

  const THEMES = {
    safe:     { bg: "#071f10", border: "#22c55e", accent: "#4ade80", label: "✅ SAFE" },
    low:      { bg: "#1a2000", border: "#84cc16", accent: "#bef264", label: "⚠ LOW RISK" },
    medium:   { bg: "#2a1a00", border: "#f59e0b", accent: "#fcd34d", label: "⚠ MEDIUM RISK" },
    high:     { bg: "#2a0a0a", border: "#ef4444", accent: "#fca5a5", label: "🚨 HIGH RISK" },
    critical: { bg: "#1a0000", border: "#dc2626", accent: "#ff4444", label: "⛔ CRITICAL" },
    unknown:  { bg: "#1a1a1a", border: "#6b7280", accent: "#9ca3af", label: "? UNKNOWN" }
  };

  function showTooltip(x, y, analysis, extra = {}) {
    const tip = getTooltip();
    const level = analysis.riskLevel || "unknown";
    const theme = THEMES[level] || THEMES.unknown;

    const warningItems = (analysis.warnings || [])
      .slice(0, 4)
      .map(w => `<div style="color:${theme.accent};margin-top:4px;font-size:11px">${escHtml(w)}</div>`)
      .join("");

    const layerBadges = analysis.layers
      ? Object.entries(analysis.layers)
          .filter(([, v]) => v)
          .map(([k]) => `<span style="background:rgba(255,255,255,0.08);padding:1px 5px;border-radius:3px;font-size:9px;margin-right:3px">${k}</span>`)
          .join("")
      : "";

    const extraInfo = extra.type === "email"
      ? `<div style="margin-top:6px;padding-top:6px;border-top:1px solid rgba(255,255,255,0.1);font-size:10px;color:#9ca3af">
           📧 Sender: ${escHtml(extra.sender || "")} ${extra.senderDomain ? `(${escHtml(extra.senderDomain)})` : ""}
         </div>`
      : "";

    tip.style.background = theme.bg;
    tip.style.border = `1px solid ${theme.border}`;
    tip.style.color = "#e5e7eb";

    tip.innerHTML = `
      <div style="display:flex;align-items:center;gap:6px;margin-bottom:6px">
        <span style="background:${theme.border};color:#000;padding:2px 7px;border-radius:4px;font-weight:700;font-size:10px;letter-spacing:0.05em">${theme.label}</span>
        <span style="color:#6b7280;font-size:10px">Score: ${100 - (analysis.riskScore || 0)}/100 safety</span>
      </div>
      <div style="color:#d1d5db;font-size:11px;word-break:break-all;max-height:40px;overflow:hidden">
        ${escHtml((analysis.url || "").substring(0, 90))}${(analysis.url || "").length > 90 ? "…" : ""}
      </div>
      ${warningItems}
      ${extraInfo}
      ${layerBadges ? `<div style="margin-top:6px">${layerBadges}</div>` : ""}
      <div style="color:#374151;font-size:9px;margin-top:5px">TrustGuard Pro v2.0</div>
    `;

    positionTooltip(tip, x, y);
    tip.style.opacity = "1";
    tip.style.display = "block";
  }

  function positionTooltip(tip, x, y) {
    const vw = window.innerWidth, vh = window.innerHeight;
    let left = x + 14, top = y + 14;
    if (left + 360 > vw) left = x - 360;
    if (top + 200 > vh) top = y - 200;
    tip.style.left = left + "px";
    tip.style.top = top + "px";
  }

  function hideTooltip() {
    if (tooltipEl) {
      tooltipEl.style.opacity = "0";
      setTimeout(() => { if (tooltipEl) tooltipEl.style.display = "none"; }, 150);
    }
  }

  // ─── Hover URL Analysis ───────────────────────────────────────────────────────

  function attachHoverListeners() {
    document.addEventListener("mouseover", (e) => {
      const anchor = e.target.closest("a[href]");
      if (!anchor) return;
      const href = anchor.href;
      if (!href || href.startsWith("javascript:") || href.startsWith("mailto:")) return;

      clearTimeout(hoverDebounce);
      hoverDebounce = setTimeout(() => {
        chrome.runtime.sendMessage({ type: "ANALYZE_URL", url: href }, (response) => {
          if (chrome.runtime.lastError || !response) return;
          const { analysis } = response;
          showTooltip(e.clientX, e.clientY, analysis);
          if (analysis.riskLevel === "safe") setTimeout(hideTooltip, 1200);
        });
      }, 200);
    });

    document.addEventListener("mousemove", (e) => {
      if (tooltipEl && tooltipEl.style.opacity === "1") {
        positionTooltip(tooltipEl, e.clientX, e.clientY);
      }
    });

    document.addEventListener("mouseout", (e) => {
      if (e.target.closest("a[href]")) {
        clearTimeout(hoverDebounce);
        setTimeout(hideTooltip, 400);
      }
    });
  }

  // ─── Email Mode ───────────────────────────────────────────────────────────────
  // Attaches hover listeners to email sender elements in webmail clients

  function attachEmailModeListeners() {
    if (isEmailMode) return;
    isEmailMode = true;

    // Gmail selectors for sender name and subject
    const EMAIL_SELECTORS = [
      // Gmail
      ".go span[email]", ".gD", ".g2",
      // Outlook Web
      ".allowTextSelection .OZZZK", "[data-convid]",
      // Yahoo Mail
      ".sender", ".from",
      // Generic fallbacks
      "[data-sender]", "[data-from]", ".email-from", ".msg-from"
    ];

    const selectorString = EMAIL_SELECTORS.join(", ");

    document.addEventListener("mouseover", (e) => {
      if (!isEmailMode) return;

      const senderEl = EMAIL_SELECTORS.reduce((found, sel) => {
        return found || e.target.closest(sel);
      }, null);

      if (!senderEl) return;

      clearTimeout(hoverDebounce);
      hoverDebounce = setTimeout(() => {
        // Extract email metadata from element or nearby DOM
        const emailData = extractEmailDataFromDOM(senderEl, e.target);

        if (!emailData) return;

        chrome.runtime.sendMessage({ type: "ANALYZE_EMAIL", emailData }, (response) => {
          if (chrome.runtime.lastError || !response?.result) return;
          const result = response.result;

          // Build a synthetic "analysis" for the common tooltip renderer
          showTooltip(e.clientX, e.clientY, {
            url: `mailto:${emailData.emailAddress}`,
            riskLevel: result.riskLevel,
            riskScore: result.riskScore,
            warnings: result.warnings,
            layers: { email_heuristic: true }
          }, {
            type: "email",
            sender: emailData.displayName,
            senderDomain: result.sender?.senderDomain
          });

          if (result.riskLevel === "safe") setTimeout(hideTooltip, 1500);
        });
      }, 250);
    });
  }

  /**
   * Extract email metadata from a hovered DOM element.
   * Tries multiple strategies for different webmail clients.
   */
  function extractEmailDataFromDOM(senderEl, targetEl) {
    let displayName = "", emailAddress = "", subject = "";

    // Gmail: data-hovercard-id contains email
    displayName = senderEl.textContent?.trim() || "";
    emailAddress = senderEl.getAttribute("email") ||
                   senderEl.getAttribute("data-hovercard-id") ||
                   senderEl.getAttribute("data-sender") ||
                   senderEl.getAttribute("data-from") || "";

    // Try to find subject in nearby sibling elements
    const row = senderEl.closest("tr, li, [role='row'], .zA, .xS");
    if (row) {
      const subjectEl = row.querySelector(".y6, .bog, [data-legacy-thread-id] span, .subject, .msg-subject");
      subject = subjectEl?.textContent?.trim() || "";

      // Try to find snippet / body preview
      const snippetEl = row.querySelector(".y2, .xT, .snippet, .msg-snippet");
      const bodySnippet = snippetEl?.textContent?.trim() || "";

      if (!displayName && !emailAddress) return null;
      return { displayName, emailAddress, subject, bodySnippet };
    }

    if (!displayName && !emailAddress) return null;
    return { displayName, emailAddress, subject, bodySnippet: "" };
  }

  function detachEmailModeListeners() {
    isEmailMode = false;
    // Listeners are attached on the document — emailMode flag gates execution
  }

  // ─── Risk Banner ──────────────────────────────────────────────────────────────

  function showRiskBanner(analysis) {
    const existing = document.getElementById("tg-risk-banner");
    if (existing) existing.remove();

    const level = analysis.riskLevel;
    if (level === "safe" || level === "low") return;

    const levelConfig = {
      medium: { bg: "linear-gradient(90deg,#78350f,#92400e)", border: "#f59e0b", icon: "⚠️", text: "Proceed with caution" },
      high:   { bg: "linear-gradient(90deg,#7f1d1d,#991b1b)", border: "#ef4444", icon: "🚨", text: "This site appears dangerous" },
      critical:{ bg: "linear-gradient(90deg,#450a0a,#7f1d1d)", border: "#dc2626", icon: "⛔", text: "DO NOT interact with this site" }
    };

    const cfg = levelConfig[level] || levelConfig.high;
    const topWarning = analysis.warnings[0] || "Suspicious indicators detected";

    const banner = document.createElement("div");
    banner.id = "tg-risk-banner";
    banner.style.cssText = `
      position:fixed;top:0;left:0;right:0;z-index:2147483646;
      background:${cfg.bg};border-bottom:2px solid ${cfg.border};
      color:#fff;padding:10px 16px;
      font-family:'Segoe UI',system-ui,sans-serif;font-size:13px;
      display:flex;align-items:center;justify-content:space-between;
      box-shadow:0 2px 20px rgba(0,0,0,0.5);
    `;

    // Safety score displayed as "X/100 SAFE" (100 = safest)
    const displayScore = 100 - (analysis.riskScore || 0);

    banner.innerHTML = `
      <div style="display:flex;align-items:center;gap:10px">
        <span style="font-size:20px">${cfg.icon}</span>
        <div>
          <strong>TrustGuard Warning:</strong> ${cfg.text}
          <div style="font-size:11px;color:#fca5a5;margin-top:2px">${escHtml(topWarning)}</div>
        </div>
      </div>
      <div style="display:flex;gap:8px;align-items:center">
        <span style="background:rgba(255,255,255,0.15);padding:2px 8px;border-radius:4px;font-size:11px">
          Safety: ${displayScore}/100
        </span>
        <button id="tg-banner-close" style="
          background:transparent;border:1px solid rgba(255,255,255,0.3);
          color:#fff;padding:4px 10px;border-radius:4px;cursor:pointer;font-size:12px
        ">Dismiss</button>
      </div>
    `;

    document.body.insertBefore(banner, document.body.firstChild);
    document.getElementById("tg-banner-close")?.addEventListener("click", () => banner.remove());
    if (level === "medium") setTimeout(() => banner?.remove(), 15000);
  }

  // ─── Cookie Alert Banner ──────────────────────────────────────────────────────

  function showCookieAlert(cookieMeta) {
    const existing = document.getElementById("tg-cookie-alert");
    if (existing) return; // Don't stack

    const alert = document.createElement("div");
    alert.id = "tg-cookie-alert";
    alert.style.cssText = `
      position:fixed;bottom:20px;left:20px;z-index:2147483645;
      max-width:320px;background:#0f172a;border:1px solid #f59e0b;
      border-radius:10px;padding:12px 16px;font-family:'Segoe UI',system-ui,sans-serif;
      font-size:12px;color:#e2e8f0;box-shadow:0 8px 24px rgba(0,0,0,0.5);
      animation:tg-slide-in 0.3s ease;
    `;

    const flagLabels = {
      tracking: "🔍 Tracking cookie",
      auth: "🔑 Auth cookie",
      supercookie: "🕸 Supercookie (>1yr expiry)",
      auth_insecure: "🚨 Auth cookie over HTTP!",
      auth_accessible_js: "⚠ Auth cookie readable by JS",
      cookie_flood: "💥 Cookie flood detected"
    };

    const flagText = (cookieMeta.flags || []).map(f => flagLabels[f] || f).join("<br>");

    alert.innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">
        <strong style="color:#fcd34d">🍪 Cookie Alert</strong>
        <button id="tg-cookie-close" style="background:transparent;border:none;color:#6b7280;cursor:pointer;font-size:16px">✕</button>
      </div>
      <div style="color:#94a3b8;font-size:11px">
        <strong style="color:#e2e8f0">${escHtml(cookieMeta.name)}</strong> on ${escHtml(cookieMeta.domain)}<br>
        ${flagText}
      </div>
    `;

    document.body.appendChild(alert);
    document.getElementById("tg-cookie-close")?.addEventListener("click", () => alert.remove());
    setTimeout(() => alert?.remove(), 8000);
  }

  // ─── Form Monitoring ──────────────────────────────────────────────────────────

  function monitorForms() {
    document.addEventListener("submit", (e) => {
      const form = e.target;
      if (!form || form.tagName !== "FORM") return;

      const hasPassword = form.querySelector("input[type='password']");
      if (!hasPassword) return;

      const action = form.action || window.location.href;
      let actionOrigin, pageOrigin;

      try {
        actionOrigin = new URL(action).origin;
        pageOrigin = window.location.origin;
      } catch { return; }

      if (actionOrigin !== pageOrigin) {
        e.preventDefault();
        const confirmed = confirm(
          `⚠ TrustGuard Warning:\n\nThis form is submitting your credentials to:\n${actionOrigin}\n\n` +
          `But you are on:\n${pageOrigin}\n\nThis may be a phishing attempt. Continue anyway?`
        );
        if (confirmed) form.submit();
      }
    }, true);
  }

  // ─── Snippet Selector ─────────────────────────────────────────────────────────

  function showSnippetSelector(screenshotDataUrl) {
    if (snippetOverlayEl) return;
    isSnippetMode = true;

    snippetOverlayEl = document.createElement("div");
    snippetOverlayEl.id = "tg-snippet-overlay";
    snippetOverlayEl.style.cssText = `
      position:fixed;inset:0;z-index:2147483647;cursor:crosshair;user-select:none;
    `;

    const imgLayer = document.createElement("img");
    imgLayer.src = screenshotDataUrl;
    imgLayer.style.cssText = `
      position:absolute;inset:0;width:100%;height:100%;opacity:0.55;pointer-events:none;
    `;
    snippetOverlayEl.appendChild(imgLayer);

    const label = document.createElement("div");
    label.style.cssText = `
      position:absolute;top:16px;left:50%;transform:translateX(-50%);
      background:rgba(0,0,0,0.85);color:#fff;padding:8px 18px;border-radius:8px;
      font-family:system-ui,sans-serif;font-size:14px;pointer-events:none;
      border:1px solid rgba(255,255,255,0.2);
    `;
    label.textContent = "Drag to select area for analysis — Press ESC to cancel";
    snippetOverlayEl.appendChild(label);

    const selRect = document.createElement("div");
    selRect.style.cssText = `
      position:absolute;border:2px dashed #3b82f6;background:rgba(59,130,246,0.15);
      pointer-events:none;display:none;
    `;
    snippetOverlayEl.appendChild(selRect);

    let startX = 0, startY = 0, dragging = false;

    snippetOverlayEl.addEventListener("mousedown", (e) => {
      e.preventDefault();
      dragging = true; startX = e.clientX; startY = e.clientY;
      selRect.style.display = "block";
      selRect.style.left = startX + "px"; selRect.style.top = startY + "px";
      selRect.style.width = "0"; selRect.style.height = "0";
    });

    snippetOverlayEl.addEventListener("mousemove", (e) => {
      if (!dragging) return;
      selRect.style.left = Math.min(e.clientX, startX) + "px";
      selRect.style.top = Math.min(e.clientY, startY) + "px";
      selRect.style.width = Math.abs(e.clientX - startX) + "px";
      selRect.style.height = Math.abs(e.clientY - startY) + "px";
    });

    snippetOverlayEl.addEventListener("mouseup", async (e) => {
      if (!dragging) return;
      dragging = false;
      const x = Math.min(e.clientX, startX), y = Math.min(e.clientY, startY);
      const w = Math.abs(e.clientX - startX), h = Math.abs(e.clientY - startY);
      if (w < 20 || h < 20) return;

      label.textContent = "🔍 Analyzing selection...";
      const canvas = document.createElement("canvas");
      const dpr = window.devicePixelRatio || 1;
      canvas.width = w * dpr; canvas.height = h * dpr;
      const ctx = canvas.getContext("2d");
      const img = new Image();
      img.onload = async () => {
        ctx.drawImage(img, x * dpr, y * dpr, w * dpr, h * dpr, 0, 0, w * dpr, h * dpr);
        const croppedDataUrl = canvas.toDataURL("image/png");
        chrome.runtime.sendMessage({ type: "ANALYZE_SNIPPET", imageDataUrl: croppedDataUrl }, (response) => {
          closeSnippetOverlay();
          if (response?.result) showSnippetResultCard(response.result);
        });
      };
      img.src = screenshotDataUrl;
    });

    document.addEventListener("keydown", handleEscKey);
    document.body.appendChild(snippetOverlayEl);
  }

  function handleEscKey(e) { if (e.key === "Escape") closeSnippetOverlay(); }

  function closeSnippetOverlay() {
    isSnippetMode = false;
    snippetOverlayEl?.remove();
    snippetOverlayEl = null;
    document.removeEventListener("keydown", handleEscKey);
  }

  function showSnippetResultCard(result) {
    document.getElementById("tg-snippet-result")?.remove();
    const ai = result.aiDetection;
    const isAI = ai?.isAIGenerated;
    const confidence = ai ? Math.round(ai.confidence * 100) : 0;

    const card = document.createElement("div");
    card.id = "tg-snippet-result";
    card.style.cssText = `
      position:fixed;bottom:24px;right:24px;z-index:2147483647;width:310px;
      background:#0f172a;border:1px solid ${isAI ? "#ef4444" : "#22c55e"};
      border-radius:12px;padding:16px;font-family:'Segoe UI',system-ui,sans-serif;
      font-size:13px;color:#e2e8f0;box-shadow:0 8px 32px rgba(0,0,0,0.6);
      animation:tg-slide-in 0.3s ease;
    `;

    card.innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px">
        <strong style="color:${isAI ? "#f87171" : "#4ade80"}">
          ${isAI ? "🤖 AI Media Detected" : "✅ Likely Authentic Media"}
        </strong>
        <button id="tg-result-close" style="background:transparent;border:none;color:#6b7280;cursor:pointer;font-size:16px">✕</button>
      </div>
      <div style="background:#1e293b;border-radius:6px;padding:8px;margin-bottom:8px">
        <div style="font-size:12px;color:#94a3b8">Confidence: <strong style="color:#e2e8f0">${confidence}%</strong></div>
        <div style="font-size:12px;color:#94a3b8;margin-top:4px">${escHtml(ai?.label || "Analysis complete")}</div>
      </div>
      ${ai?.details?.length ? `<ul style="margin:0;padding-left:16px;font-size:11px;color:#94a3b8;line-height:1.7">${ai.details.map(d => `<li>${escHtml(d)}</li>`).join("")}</ul>` : ""}
      <div style="margin-top:8px;font-size:10px;color:#4b5563">${escHtml(ai?.note || "")}</div>
    `;

    document.body.appendChild(card);
    document.getElementById("tg-result-close")?.addEventListener("click", () => card.remove());
    setTimeout(() => card?.remove(), 20000);
  }

  // ─── Screen Monitoring ────────────────────────────────────────────────────────

  function runScreenMonitoring() {
    const images = Array.from(document.querySelectorAll("img,video"))
      .map(el => ({ tag: el.tagName.toLowerCase(), src: el.src || el.currentSrc || "", width: el.offsetWidth, height: el.offsetHeight, alt: el.alt || "" }))
      .filter(img => img.src && img.width > 50 && img.height > 50)
      .slice(0, 20);

    chrome.runtime.sendMessage({ type: "SCREEN_MONITOR_RESULT", images });
  }

  // ─── Utility ──────────────────────────────────────────────────────────────────

  function escHtml(str) {
    return (str || "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  }

  // ─── Message Handler ──────────────────────────────────────────────────────────

  chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    switch (message.type) {
      case "URL_RISK_ALERT":
        showRiskBanner(message.analysis);
        sendResponse({ ok: true });
        break;

      case "SHOW_SNIPPET_SELECTOR":
        showSnippetSelector(message.screenshotDataUrl);
        sendResponse({ ok: true });
        break;

      case "ENTER_SNIPPET_MODE":
        sendResponse({ ok: true });
        break;

      case "ENTER_EMAIL_MODE":
        attachEmailModeListeners();
        showToast("📧 TrustGuard Email Mode active — hover senders to analyze");
        sendResponse({ ok: true });
        break;

      case "EXIT_EMAIL_MODE":
        detachEmailModeListeners();
        sendResponse({ ok: true });
        break;

      case "RUN_SCREEN_MONITOR":
        runScreenMonitoring();
        sendResponse({ ok: true });
        break;

      case "COOKIE_ALERT":
        showCookieAlert(message.cookieMeta);
        sendResponse({ ok: true });
        break;

      case "PLAY_SOUND":
        playActivationSound(message.enabled);
        sendResponse({ ok: true });
        break;

      case "PING":
        sendResponse({ pong: true });
        break;
    }
    return true;
  });

  // ─── Toast Notification ───────────────────────────────────────────────────────

  function showToast(text) {
    const toast = document.createElement("div");
    toast.style.cssText = `
      position:fixed;top:60px;left:50%;transform:translateX(-50%);
      background:#1e293b;border:1px solid #3b82f6;color:#e2e8f0;
      padding:8px 18px;border-radius:8px;font-family:system-ui,sans-serif;
      font-size:13px;z-index:2147483646;box-shadow:0 4px 16px rgba(0,0,0,0.4);
      animation:tg-slide-in 0.25s ease;
    `;
    toast.textContent = text;
    document.body.appendChild(toast);
    setTimeout(() => toast?.remove(), 3000);
  }

  // ─── Initialize ───────────────────────────────────────────────────────────────

  if (document.body && !window.location.href.startsWith("chrome-extension://")) {
    attachHoverListeners();
    monitorForms();

    chrome.runtime.sendMessage({ type: "ANALYZE_URL", url: window.location.href }, (response) => {
      if (response?.analysis && response.analysis.riskScore >= 50) {
        showRiskBanner(response.analysis);
      }
    });
  }

})();
