/**
 * TrustGuard - Snippet Scanner Utility (v2 — Service Worker Safe)
 *
 * IMPORTANT: new Image(), canvas image drawing, and FileReader
 * cannot run in a MV3 service worker. Image cropping stays in content.js.
 * This file only handles: tab capture + AI analysis (no DOM APIs).
 */

/**
 * Capture the visible portion of the active tab as a PNG data URL.
 * Safe to call from the background service worker.
 */
export async function captureVisibleTab(windowId) {
  return new Promise((resolve, reject) => {
    chrome.tabs.captureVisibleTab(
      windowId,
      { format: "png", quality: 90 },
      (dataUrl) => {
        if (chrome.runtime.lastError) {
          reject(new Error(chrome.runtime.lastError.message));
        } else {
          resolve(dataUrl);
        }
      }
    );
  });
}

/**
 * Mock AI-generated image detector — no DOM APIs, safe in service worker.
 * Replace with a real fetch() call to your ML endpoint in production.
 */
export async function detectAIGeneratedMedia(imageDataUrl) {
  await new Promise(r => setTimeout(r, 800));

  const mockScenarios = [
    {
      isAIGenerated: false,
      confidence: 0.05,
      label: "Likely authentic media",
      details: ["No GAN artifacts detected", "Natural noise distribution", "EXIF metadata consistent"]
    },
    {
      isAIGenerated: false,
      confidence: 0.18,
      label: "Probably authentic",
      details: ["Minor compression artifacts", "Slight upscaling detected", "Metadata present"]
    },
    {
      isAIGenerated: true,
      confidence: 0.76,
      label: "Possibly AI-generated",
      details: ["Smooth gradients inconsistent with camera", "Texture artifacts detected", "No EXIF data"]
    },
    {
      isAIGenerated: true,
      confidence: 0.91,
      label: "Likely AI-generated (deepfake risk)",
      details: ["High-confidence GAN fingerprint", "Facial landmarks irregular", "Background blending artifacts"]
    }
  ];

  const scenario = mockScenarios[Math.floor(Math.random() * mockScenarios.length)];
  return {
    ...scenario,
    analysisMethod: "mock_detector_v1",
    timestamp: Date.now(),
    imageSize: imageDataUrl ? imageDataUrl.length : 0,
    note: "MVP: Result is simulated. Integrate a real AI detector for production."
  };
}

export async function analyzeSnippetForQR(imageDataUrl) {
  return {
    qrDetected: false,
    message: "QR scanning requires jsQR library (not included in MVP)"
  };
}

export async function runSnippetAnalysis(imageDataUrl) {
  const [aiResult, qrResult] = await Promise.all([
    detectAIGeneratedMedia(imageDataUrl),
    analyzeSnippetForQR(imageDataUrl)
  ]);

  const flags = [];
  if (aiResult.isAIGenerated && aiResult.confidence > 0.7) flags.push("AI_GENERATED_MEDIA");
  if (qrResult.qrDetected) flags.push("QR_CODE_DETECTED");

  return {
    aiDetection: aiResult,
    qrDetection: qrResult,
    flags,
    overallRisk: flags.length > 0 ? "medium" : "safe",
    timestamp: Date.now()
  };
}
