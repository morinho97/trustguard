# 🛡 TrustGuard Pro v2.0 — Setup & Testing Guide

> **Chrome Manifest V3 | Zero external dependencies by default | Free API integrations optional**

---

## 📁 Complete File Structure

Place ALL files exactly as shown below. The folder name must be `trustguard-pro/`.

```
trustguard-pro/
│
├── manifest.json              ← Updated (v2.0) — new permissions added
├── background.js              ← Updated — cookie monitor, email mode, icon state, API orchestration
├── content.js                 ← Updated — email hover tooltips, cookie alerts, sound on toggle
├── popup.html                 ← Updated — safety score ring, Web/Email mode toggle, Cookies tab, API Keys tab
├── popup.js                   ← Updated — all new UI logic
├── styles.css                 ← Updated — cookie alert animation, toast, email tooltip styles
│
├── utils/
│   ├── urlAnalyzer.js         ← Updated — RDAP domain age, entropy scoring, API workflow, caching
│   ├── emailAnalyzer.js       ← NEW — zero-trust email analysis (sender spoofing, urgency keywords, link extraction)
│   ├── cookieMonitor.js       ← NEW — tracking/auth/supercookie detection, flood detection, 7-day log
│   ├── networkMonitor.js      ← Unchanged
│   ├── downloadMonitor.js     ← Unchanged
│   └── snippetScanner.js      ← Unchanged
│
└── icons/
    ├── icon16.png
    ├── icon48.png
    └── icon128.png
```

---

## 🚀 Installation

### Step 1 — Open Chrome Extensions
```
chrome://extensions
```
Enable **Developer Mode** (top-right toggle).

### Step 2 — Load the Extension
1. Click **"Load unpacked"**
2. Select the `trustguard-pro/` folder
3. TrustGuard Pro v2.0 will appear in your extensions list

### Step 3 — Pin It
Click the puzzle-piece 🧩 icon → Pin **TrustGuard Pro**

### Step 4 — Verify It Loaded
- The badge on the extension icon should show **"ON"** in **green**
- Clicking the icon opens the popup with the animated safety score ring

---

## 🔑 Obtaining Free API Keys (Optional but Recommended)

API keys dramatically improve detection accuracy. Without them, TrustGuard uses local heuristics only (still very effective). APIs are only called when the local heuristic score is ≥ 10, to preserve your free quota.

---

### Key 1: Google Safe Browsing API (10,000 free requests/day)

**What it does:** Checks URLs against Google's live database of phishing, malware, and unwanted software sites. Most powerful signal available for free.

**Step-by-step:**

1. Go to [https://console.cloud.google.com/](https://console.cloud.google.com/)
2. Sign in with your Google account
3. Click **"Select a project"** → **"New Project"** → name it `TrustGuard` → **Create**
4. In the left sidebar: **APIs & Services → Library**
5. Search for **"Safe Browsing API"** → Click it → Click **"Enable"**
6. Go to **APIs & Services → Credentials**
7. Click **"+ Create Credentials"** → **"API Key"**
8. Copy the key (starts with `AIza...`)
9. *(Optional but recommended)* Click **"Edit API key"** → under "API restrictions" select "Safe Browsing API" → Save

**No billing required** for non-commercial use under 10,000 requests/day.

**Adding to TrustGuard:**
- Open the TrustGuard popup → click **"API Keys"** tab
- Paste your key into the **"Google Safe Browsing API Key"** field
- Click **Save** — the dot turns green

---

### Key 2: AbuseIPDB API (1,000 free requests/day)

**What it does:** Checks IP addresses against a community-reported database of malicious IPs. Useful when a URL uses a raw IP address (e.g. `http://45.33.32.156/login`).

**Step-by-step:**

1. Go to [https://www.abuseipdb.com/register](https://www.abuseipdb.com/register)
2. Create a free account (email + password, no credit card)
3. Verify your email
4. Go to [https://www.abuseipdb.com/account/api](https://www.abuseipdb.com/account/api)
5. Click **"Create Key"** → name it `TrustGuard` → **Create**
6. Copy the API key

**Adding to TrustGuard:**
- Open the TrustGuard popup → click **"API Keys"** tab
- Paste your key into the **"AbuseIPDB API Key"** field
- Click **Save** — the dot turns green

---

### Key 3: RDAP Domain Age (No Key Required — Completely Free)

RDAP (Registration Data Access Protocol) is a public internet standard. TrustGuard uses `rdap.org` as the lookup endpoint. No registration needed. It checks how old a domain is — domains less than 30 days old get +20 risk points.

This runs automatically for any URL with a heuristic score ≥ 10.

---

## 🧪 Testing Each Feature

### Test 1: Safety Score Ring (100 = safest, 0 = most dangerous)
1. Visit `https://google.com` → Score should show **100** (green ring, full circle)
2. Visit `http://paypa1-secure.xyz` (don't worry — just type it into a test HTML file, don't actually load it)
3. Hover the link → tooltip should show **CRITICAL** with a very low safety score

**What changed from v1.0:** Score is now displayed as `Safety: 100/100` (safest) down to `0/100` (critical). The old system showed raw risk score where higher = worse, which was counterintuitive.

---

### Test 2: Hover URL Analyzer
1. Visit any news site (e.g., BBC, NYT)
2. Hover over links — a tooltip appears showing safety score, risk level, and warnings
3. For higher risk, create a local HTML file with:
```html
<a href="http://paypa1-secure-login.xyz/verify?account=12345">Hover me</a>
<a href="https://microsoft-update.click/windows-security-alert">Hover me</a>
<a href="http://192.168.1.1/login.php">Hover me</a>
```
Open it in Chrome (File → Open) and hover each link.

**Expected:** Red/orange tooltips with specific warnings for each link.

---

### Test 3: Google Safe Browsing Integration
1. Add your GSB API key (see above)
2. Visit [http://testsafebrowsing.appspot.com/](http://testsafebrowsing.appspot.com/)
3. This is Google's official test page for Safe Browsing — all links are safe to test
4. Click **"Social Engineering"** test link
5. TrustGuard should immediately show a **CRITICAL** banner + GSB layer badge in the scan tab

**Note:** The banner appears ~1.5s after page load (intentional delay to let the page render first).

---

### Test 4: Email Mode (Gmail / Outlook / Yahoo Mail)
1. Open the TrustGuard popup
2. Click **📧 Email** button (top of popup, next to 🌐 Web)
3. The purple "Email Mode active" banner appears
4. Open **Gmail** (mail.google.com) in the current tab
5. Hover your mouse over any sender name in the inbox list
6. A tooltip appears showing:
   - Whether the display name matches the actual sending domain
   - Urgency keyword detection in the subject
   - Suspicious link analysis from the email preview

**What to look for in the tooltip:**
- ✅ Safe: Known sender, domain matches display name, no urgency language
- 🚨 High risk: Display name says "PayPal" but email is from `gmail.com`

**Supported webmail clients:** Gmail, Outlook Web (outlook.live.com, outlook.office.com), Yahoo Mail. Other clients will use generic CSS selectors as fallback.

---

### Test 5: Cookie Tracker
1. Open TrustGuard popup → click **"Cookies"** tab
2. Visit `https://amazon.com` or `https://facebook.com`
3. Wait 5–10 seconds, then reopen the popup
4. The Cookies tab shows:
   - Count of cookies set by this domain
   - Labels: 🔍 tracking / 🔑 auth / 🕸 supercookie / ⚠ insecure
   - Risk summary with specific warnings

**What each label means:**
| Label | Meaning |
|---|---|
| 🔍 tracking | Cookie matches known analytics patterns (GA, Hotjar, Facebook Pixel, etc.) |
| 🔑 auth | Session/authentication cookie (PHPSESSID, connect.sid, JWT, etc.) |
| 🕸 supercookie | Expiry > 1 year — browser fingerprinting risk |
| ⚠ insecure auth | Auth cookie served over HTTP or accessible by JavaScript |

**Important:** TrustGuard NEVER stores cookie values — only name, domain, flags, and expiry metadata.

---

### Test 6: Cookie Flood Detection
This triggers when a site writes 15+ cookies within 5 seconds. Some ad networks do this.
1. Visit an aggressive ad-heavy page
2. Check the Cookies tab — if flooded, you'll see a `💥 cookie_flood` alert

---

### Test 7: RDAP Domain Age Check
1. Ensure you have at least one API key set (or just enable heuristics — RDAP runs without any key)
2. Hover over a link to a brand new domain
3. If the domain is < 30 days old, you'll see: `⚠ Domain is only X days old — newly registered domains are high-risk`

**To simulate:** You can check when a domain was registered at [https://rdap.org/domain/example.com](https://rdap.org/domain/example.com)

---

### Test 8: Download Monitor
1. Try downloading any `.exe` or `.bat` file from an unknown website
2. TrustGuard shows a Chrome notification: risk level + filename
3. For **critical** downloads (e.g. `.exe` from untrusted domain + suspicious MIME), the download is automatically **paused**

**Test safely:** Visit `https://the-internet.herokuapp.com/download` — it has safe test downloads.

---

### Test 9: Power Button Sound + Icon
1. Click the power button ⏻ in the popup
2. **Turning ON:** You hear a rising three-tone chord (440Hz → 660Hz → 880Hz)
3. **Turning OFF:** You hear a descending two-tone (440Hz → 330Hz)
4. The badge on the extension icon changes: **green "ON"** vs **red "OFF"**

Note: Browser must be interacted with recently for AudioContext to start (Chrome security policy).

---

### Test 10: Snippet Scan (Deepfake Detection)
1. Navigate to a page with images
2. Click TrustGuard popup → **"✂ Snippet Scan"** button
3. Popup closes, full-page overlay appears
4. **Drag** to select any image on the page
5. Result card appears in bottom-right corner showing:
   - AI-Generated or Authentic
   - Confidence percentage
   - Detection details

**Note (MVP):** AI detection is currently mocked with randomized scenarios. To integrate real detection, replace `detectAIGeneratedMedia()` in `utils/snippetScanner.js` with a real API call (Hive Moderation, or a local Python model).

---

## 🌐 API Workflow (How All Layers Work Together)

```
User hovers a URL
        ↓
[Layer 1] Local Heuristics (instant, no network)
  - Blocklist check
  - Typosquatting (Levenshtein distance)
  - Suspicious TLD, keywords, IP address
  - URL entropy, digit ratio, obfuscation
  → If score < 10: Mark SAFE, skip APIs
        ↓
[Layer 2] Google Safe Browsing (if API key set)
  - Query Google's live threat database
  → If threat found: Mark CRITICAL immediately
        ↓
[Layer 3] RDAP Domain Age (no key needed, free)
  - Check when domain was registered
  → If < 30 days old: +20 risk points
        ↓
[Layer 4] AbuseIPDB (if API key set, IP URLs only)
  - Check IP reputation against community database
  → If abuse score > 50%: +40 risk points
        ↓
Final composite score → Display safety score (100 → 0)
```

Results are cached for 10 minutes per URL to avoid re-querying APIs.

---

## ⚠ Known Limitations & Issues

### Functional Limitations

| Limitation | Details |
|---|---|
| AI detection is mocked | The snippet scanner returns randomized results. Replace `detectAIGeneratedMedia()` in `snippetScanner.js` with a real API |
| Email mode uses CSS selectors | Works best on Gmail. Outlook/Yahoo support is best-effort using generic selectors. DOM changes by webmail providers may break detection. |
| RDAP timeouts | Some domains don't publish RDAP data. The lookup silently fails and is skipped (4s timeout). |
| Cookie values never stored | By design — only metadata is logged. This means you cannot see what a cookie contains, only its risk profile. |
| AbuseIPDB only checks IPs | Only triggered when a URL uses a raw IP address as the hostname. Domain-based URLs skip this layer. |
| QR code scanning is a stub | Requires `jsQR` library to be added manually (see `snippetScanner.js` comments) |
| Network log resets on tab close | Per-tab network data is in-memory only. There is no persistent network history across sessions. |
| Sound requires user interaction | Chrome requires at least one user gesture before AudioContext can play sounds. If no sound plays, click anywhere on the page first. |

### Chrome MV3 Constraints

| Constraint | Impact |
|---|---|
| Service worker can sleep | Background.js may be unloaded after ~30s of inactivity. It auto-restarts on next event. |
| No persistent background page | State is stored in `chrome.storage.local` for persistence across worker restarts. |
| `webRequest` is read-only | MV3 cannot modify requests (only observe them). Blocking downloads uses `chrome.downloads.pause()` instead. |

### Privacy Notes

- No data is ever sent to TrustGuard servers (there are none)
- API calls go directly from your browser to Google/AbuseIPDB — TrustGuard is just the middleman
- Cookie logs are stored in-memory only, purged after 7 days, and never include values
- Browsing history is never stored

---

## 🔧 Customization

### Adding More Brands to Typosquatting Detection
Edit `utils/urlAnalyzer.js` → `KNOWN_BRANDS` array:
```javascript
const KNOWN_BRANDS = [
  "paypal", "google", "microsoft", /* ... add yours here */
  "yourcompany" // Add internal brand names
];
```

### Adjusting Risk Thresholds
In `utils/urlAnalyzer.js`, change score thresholds:
```javascript
if (result.riskScore >= 80) result.riskLevel = "critical"; // ← adjust these
else if (result.riskScore >= 55) result.riskLevel = "high";
else if (result.riskScore >= 30) result.riskLevel = "medium";
```

### Adding More Tracking Cookie Patterns
In `utils/cookieMonitor.js` → `TRACKING_COOKIE_PATTERNS`:
```javascript
const TRACKING_COOKIE_PATTERNS = [
  /^_ga/i,        // Google Analytics
  /^your_tracker/i, // ← Add custom patterns here
];
```

### Replacing the Mock AI Detector
In `utils/snippetScanner.js`, replace the mock with a real API call:
```javascript
export async function detectAIGeneratedMedia(imageDataUrl) {
  const response = await fetch("http://localhost:5000/detect-ai-image", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ image: imageDataUrl })
  });
  return await response.json();
}
```

---

## 📊 Feature Matrix

| Feature | Free (no key) | With GSB Key | With AbuseIPDB Key |
|---|---|---|---|
| URL heuristic analysis | ✅ | ✅ | ✅ |
| Typosquatting detection | ✅ | ✅ | ✅ |
| RDAP domain age check | ✅ | ✅ | ✅ |
| Google Safe Browsing | ❌ | ✅ | ✅ |
| IP reputation check | ❌ | ❌ | ✅ |
| Cookie monitoring | ✅ | ✅ | ✅ |
| Email mode (webmail) | ✅ | ✅ | ✅ |
| Download protection | ✅ | ✅ | ✅ |
| Snippet scanner (mock) | ✅ | ✅ | ✅ |
| Network traffic monitor | ✅ | ✅ | ✅ |
| Sound on toggle | ✅ | ✅ | ✅ |

---

*TrustGuard Pro v2.0 — Built with zero-trust principles. All analysis is client-side first.*
