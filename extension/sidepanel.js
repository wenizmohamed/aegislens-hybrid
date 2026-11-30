import {
  PRESETS,
  NANO_SCAN_PROMPT,
  scanContentLocally,
  mergeNanoAndLocalScan,
  scrubThreatSignals,
  verifyZeroUrlWire,
  sha256Hex,
  buildReceiptPayload,
  buildCaregiverCardFallback,
} from "../src/aegis-core.js";
import {
  loadPolicy,
  getLocalSessionId,
  sentinelModel,
  escalateForensicSignals,
  saveThreatReceipt,
  InferenceSource,
} from "../src/firebase.js";

const $ = (s) => document.querySelector(s);
const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));

let policy = { cloudModel: "gemini-4-hydrogen", escalationThreshold: 45, maxChars: 8000 };
let sentinel = null;
let lastText = "";
let lastScan = null;
const sessionId = getLocalSessionId();

async function scanLocally() {
  const text = ($("#extInput").value || "").trim().slice(0, policy.maxChars);
  if (!text) return;
  lastText = text;
  $("#scanBtn").disabled = true;
  $("#extStatus").textContent = "Scanning on-device...";

  let scan = scanContentLocally(text, { escalationThreshold: policy.escalationThreshold });
  try {
    const avail = await self.LanguageModel?.availability?.({
      expectedInputs: [{ type: "text", languages: ["en"] }],
      expectedOutputs: [{ type: "text", languages: ["en"] }],
    }).catch(() => "unavailable");
    if ((avail === "available" || avail === "readily") && sentinel) {
      await sentinel.initializeDeviceModel();
      const res = await sentinel.generateContent(NANO_SCAN_PROMPT(text));
      scan = mergeNanoAndLocalScan(scan, JSON.parse(res.response.text()));
    }
  } catch {}

  lastScan = scan;
  const cls = scan.verdict === "SAFE" ? "verdict-box ok" : "verdict-box danger";
  $("#extVerdict").className = cls;
  $("#extVerdict").innerHTML = `
    <strong>${esc(scan.verdict)} (${scan.riskScore}/100)</strong> · ${esc(scan.category)}<br/>
    <span>${esc(scan.plainLanguage.headline)}</span>
  `;
  $("#extBullets").innerHTML = scan.plainLanguage.bullets.map((b) => `<li>${esc(b)}</li>`).join("");
  $("#escalateBtn").disabled = false;
  $("#extBadge").textContent = `${scan.elapsedMs}ms · 0 B Sent`;
  $("#extStatus").textContent = `Local scan complete (${scan.detector}) at $0.00. Zero URLs uploaded.`;
  $("#scanBtn").disabled = false;
}

async function escalateToCloud() {
  if (!lastScan) return;
  const lang = $("#extLang").value || "en";
  $("#escalateBtn").disabled = true;
  $("#extStatus").textContent = "Scrubbing URLs & PII locally and verifying Zero-URL Wire Guard...";

  const scrub = scrubThreatSignals(lastText, lastScan, { caregiverLang: lang });
  verifyZeroUrlWire(scrub.outboundPrompt, scrub);
  const digest = await sha256Hex(scrub.outboundPrompt);

  let output = "";
  let escalator = "in_cloud";
  let modelUsed = policy.cloudModel;
  try {
    const { res, modelUsed: m } = await escalateForensicSignals(policy, {
      local: false,
      prompt: scrub.outboundPrompt,
    });
    output = res.response.text();
    modelUsed = m;
    if (res.response.inferenceSource === InferenceSource.ON_DEVICE) escalator = "on_device";
  } catch {
    output = buildCaregiverCardFallback(lastScan, lang).markdown;
    escalator = "on_device";
    modelUsed = "local-fallback";
  }

  $("#extForensic").textContent = output;
  $("#extStatus").textContent = `Verified (${modelUsed}): ${scrub.strippedCounts.urls} URL + ${scrub.strippedCounts.totalPii} PII stripped · sha256:${digest.slice(0, 12)}`;

  const receipt = buildReceiptPayload({
    sessionId,
    scan: lastScan,
    scrub,
    escalator,
    caregiverLang: lang,
    payloadSha256: digest,
  });
  await saveThreatReceipt(receipt).catch(() => {});
  $("#escalateBtn").disabled = false;
}

async function grabPageSelection() {
  if (!chrome?.tabs?.query || !chrome?.scripting?.executeScript) return;
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.id) return;
  try {
    const [{ result }] = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      func: () => (window.getSelection?.()?.toString() || document.body?.innerText?.slice(0, 2500) || "").trim(),
    });
    if (result) {
      $("#extInput").value = result;
      await scanLocally();
    }
  } catch {
    $("#extStatus").textContent = "Cannot script this chrome:// page; paste text directly.";
  }
}

async function init() {
  $("#extInput").value = PRESETS[0].text;
  $("#grabBtn").addEventListener("click", grabPageSelection);
  $("#presetBtn").addEventListener("click", () => {
    $("#extInput").value = PRESETS[3].text;
    scanLocally();
  });
  $("#dysBtn").addEventListener("click", () => {
    if (document.documentElement.dataset.dyslexia === "on") {
      delete document.documentElement.dataset.dyslexia;
    } else {
      document.documentElement.dataset.dyslexia = "on";
    }
  });
  $("#speakBtn").addEventListener("click", () => {
    if (!lastScan || !("speechSynthesis" in window)) return;
    window.speechSynthesis.cancel();
    window.speechSynthesis.speak(new SpeechSynthesisUtterance(lastScan.plainLanguage.readAloudScript));
  });
  $("#scanBtn").addEventListener("click", scanLocally);
  $("#escalateBtn").addEventListener("click", escalateToCloud);

  if (typeof chrome !== "undefined" && chrome.storage?.local) {
    const stored = await chrome.storage.local.get("aegisPendingText").catch(() => ({}));
    if (stored?.aegisPendingText) $("#extInput").value = stored.aegisPendingText;
    chrome.storage.onChanged?.addListener((changes) => {
      if (changes.aegisPendingText?.newValue) {
        $("#extInput").value = changes.aegisPendingText.newValue;
        scanLocally();
      }
    });
  }

  try {
    sentinel = sentinelModel();
  } catch {}
  policy = await loadPolicy().catch(() => policy);
  await scanLocally();
}

init();
