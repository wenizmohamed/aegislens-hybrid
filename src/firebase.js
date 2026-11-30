// Firebase AI Logic Hybrid wiring for AegisLens:
// - Always-On Local Sentinel: InferenceMode.ONLY_ON_DEVICE (Chrome Built-in AI Gemini Nano 4)
// - User-Approved Forensic Escalator: InferenceMode.ONLY_IN_CLOUD (gemini-4-hydrogen / gemini-4-neon)
//   guarded by App Check, Remote Config, paid @google/genai relay fallback, and Zero-URL Firestore receipts.
import { initializeApp } from "firebase/app";
import { initializeAppCheck, ReCaptchaEnterpriseProvider } from "firebase/app-check";
import {
  getAI,
  getGenerativeModel,
  GoogleAIBackend,
  InferenceMode,
  InferenceSource,
} from "firebase/ai";
import { getRemoteConfig, fetchAndActivate, getValue } from "firebase/remote-config";
import {
  getFirestore,
  collection,
  addDoc,
  serverTimestamp,
  query,
  where,
  orderBy,
  limit,
  getDocs,
} from "firebase/firestore";
import { firebaseConfig, recaptchaSiteKey } from "./firebase-config.js";
import { SENTINEL_NANO_SCHEMA, CLOUD_FORENSIC_SYSTEM } from "./aegis-core.js";

export { InferenceSource };

const app = initializeApp(firebaseConfig);

// Lazy App Check initialization: keeps 100% local scans & stress tests zero-network.
let appCheckInitialized = false;
export function ensureAppCheck() {
  if (appCheckInitialized) return;
  appCheckInitialized = true;
  if (!firebaseConfig.enableAppCheck || (typeof navigator !== "undefined" && navigator.webdriver)) {
    return;
  }
  if (
    typeof location !== "undefined" &&
    (location.hostname === "localhost" ||
      location.hostname === "127.0.0.1" ||
      location.protocol === "chrome-extension:")
  ) {
    self.FIREBASE_APPCHECK_DEBUG_TOKEN = true;
  }
  try {
    initializeAppCheck(app, {
      provider: new ReCaptchaEnterpriseProvider(recaptchaSiteKey),
      isTokenAutoRefreshEnabled: true,
    });
  } catch (e) {
    console.warn("App Check lazy init skipped:", e?.message || e);
  }
}

const ai = getAI(app, { backend: new GoogleAIBackend() });
const db = getFirestore(app);
const rc = getRemoteConfig(app);
rc.settings.minimumFetchIntervalMillis = 10 * 60 * 1000;
rc.defaultConfig = {
  aegislens_cloud_model: "gemini-4-hydrogen",
  aegislens_escalation_threshold: 45,
  aegislens_allow_local_escalation: true,
  aegislens_default_caregiver_lang: "en",
  aegislens_max_chars: 8000,
};

export async function loadPolicy() {
  try {
    await fetchAndActivate(rc);
  } catch (e) {
    console.warn("Remote Config fetch skipped, using defaults:", e?.message || e);
  }
  return {
    cloudModel: getValue(rc, "aegislens_cloud_model").asString() || "gemini-4-hydrogen",
    escalationThreshold: getValue(rc, "aegislens_escalation_threshold").asNumber() || 45,
    allowLocalEscalation: getValue(rc, "aegislens_allow_local_escalation").asBoolean(),
    defaultCaregiverLang: getValue(rc, "aegislens_default_caregiver_lang").asString() || "en",
    maxChars: getValue(rc, "aegislens_max_chars").asNumber() || 8000,
    source: getValue(rc, "aegislens_cloud_model").getSource(),
  };
}

export function getLocalSessionId() {
  const key = "aegislens_session_uid";
  try {
    let id = localStorage.getItem(key);
    if (!id || !/^anon_[0-9a-f-]{36}$/.test(id)) {
      const uuid = (crypto.randomUUID ? crypto.randomUUID() : "00000000-0000-4000-8000-000000000000").toLowerCase();
      id = `anon_${uuid}`;
      localStorage.setItem(key, id);
    }
    return id;
  } catch {
    return "anon_00000000-0000-4000-8000-000000000000";
  }
}

export const CLOUD_FALLBACK_MODEL = "gemini-3.5-flash-lite";

/**
 * Always-On Local Sentinel: Gemini Nano 4 ONLY_ON_DEVICE with explicit en language options
 * (0 Chrome Prompt API console warnings) and strict JSON schema responseConstraint.
 */
export function sentinelModel() {
  return getGenerativeModel(ai, {
    mode: InferenceMode.ONLY_ON_DEVICE,
    onDeviceParams: {
      createOptions: {
        temperature: 0.1,
        topK: 1,
        expectedInputs: [{ type: "text", languages: ["en"] }],
        expectedOutputs: [{ type: "text", languages: ["en"] }],
      },
      promptOptions: { responseConstraint: SENTINEL_NANO_SCHEMA },
    },
  });
}

/**
 * Forensic Escalator: Cloud gemini-4-hydrogen / gemini-4-neon (ONLY_IN_CLOUD)
 * or Gemini Nano local mode (ONLY_ON_DEVICE) when user keeps escalation local.
 */
export function forensicModel(policy, local, modelOverride = null) {
  if (!local) ensureAppCheck();
  return getGenerativeModel(ai, {
    mode: local ? InferenceMode.ONLY_ON_DEVICE : InferenceMode.ONLY_IN_CLOUD,
    inCloudParams: {
      model: modelOverride || policy?.cloudModel || "gemini-4-hydrogen",
      systemInstruction: CLOUD_FORENSIC_SYSTEM,
      generationConfig: { temperature: 0.35 },
    },
    onDeviceParams: {
      createOptions: {
        initialPrompts: [{ role: "system", content: CLOUD_FORENSIC_SYSTEM }],
        expectedInputs: [{ type: "text", languages: ["en"] }],
        expectedOutputs: [{ type: "text", languages: ["en"] }],
      },
    },
  });
}

function isTransientCloudError(err) {
  const msg = String(err?.message || err || "");
  return /\b(500|502|503|429)\b|high demand|temporarily|unavailable|INTERNAL|fetch-error|cloud_timeout|network/i.test(
    msg
  );
}

function canUseVercelSdkRelay() {
  if (typeof location === "undefined") return false;
  return /^https?:$/.test(location.protocol) && location.hostname !== "wenizmohamed.github.io";
}

function isSparkThrottledSession() {
  try {
    return typeof sessionStorage !== "undefined" && sessionStorage.getItem("aegislens_spark_throttled") === "1";
  } catch {
    return false;
  }
}

function markSparkThrottledSession() {
  try {
    if (typeof sessionStorage !== "undefined") sessionStorage.setItem("aegislens_spark_throttled", "1");
  } catch {}
}

async function runFirebaseCloudWithTimeout(policy, modelName, prompt, ms = 25000) {
  const model = forensicModel(policy, false, modelName);
  return Promise.race([
    model.generateContent(prompt),
    new Promise((_, reject) => setTimeout(() => reject(new Error("cloud_timeout")), ms)),
  ]);
}

async function tryVercelGeminiSdk(modelName, prompt) {
  const resp = await fetch("/api/hybrid-gemini", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      model: modelName,
      systemInstruction: CLOUD_FORENSIC_SYSTEM,
      temperature: 0.35,
      maxOutputTokens: 2048,
      prompt,
    }),
  });
  if (!resp.ok) {
    const errTxt = await resp.text().catch(() => "");
    throw new Error(`sdk_relay_${resp.status}: ${errTxt.slice(0, 140)}`);
  }
  const data = await resp.json();
  if (!data?.text) throw new Error("sdk_relay_empty");
  return {
    res: {
      response: {
        text: () => data.text,
        inferenceSource: InferenceSource.IN_CLOUD,
      },
    },
    modelUsed: data.modelUsed || modelName,
    failedOver: Boolean(data.failedOver),
    viaSdk: data.sdk || "@google/genai",
  };
}

/**
 * Escalates ONLY scrubbed structural threat signals to Firebase AI Logic cloud Gemini 4,
 * with paid @google/genai Vercel relay fallback and Flash-Lite resilience.
 */
export async function escalateForensicSignals(
  policy,
  { local = false, modelOverride = null, prompt, onRetry } = {}
) {
  if (local) {
    const res = await forensicModel(policy, true).generateContent(prompt);
    return { res, modelUsed: "gemini-nano", failedOver: false, viaSdk: null };
  }

  const primary = modelOverride || policy?.cloudModel || "gemini-4-hydrogen";
  const hasSdkRelay = canUseVercelSdkRelay();

  if (hasSdkRelay && isSparkThrottledSession()) {
    try {
      onRetry?.(primary, "sdk_relay");
      return await tryVercelGeminiSdk(primary, prompt);
    } catch {}
  }

  try {
    const res = await runFirebaseCloudWithTimeout(policy, primary, prompt, 25000);
    return { res, modelUsed: primary, failedOver: false, viaSdk: null };
  } catch (firstErr) {
    if (!isTransientCloudError(firstErr)) throw firstErr;
    if (/429|quota/i.test(String(firstErr?.message || ""))) {
      markSparkThrottledSession();
    }
    if (hasSdkRelay) {
      try {
        onRetry?.(primary, "sdk_relay");
        return await tryVercelGeminiSdk(primary, prompt);
      } catch {}
    }
    onRetry?.(primary, "retry");
    await new Promise((r) => setTimeout(r, 400));
    try {
      const res = await runFirebaseCloudWithTimeout(policy, primary, prompt, 25000);
      return { res, modelUsed: primary, failedOver: false, viaSdk: null };
    } catch (secondErr) {
      if (!isTransientCloudError(secondErr) || primary === CLOUD_FALLBACK_MODEL) {
        throw secondErr;
      }
      onRetry?.(CLOUD_FALLBACK_MODEL, "failover");
      const res = await runFirebaseCloudWithTimeout(policy, CLOUD_FALLBACK_MODEL, prompt, 12000);
      return { res, modelUsed: CLOUD_FALLBACK_MODEL, failedOver: true, viaSdk: null };
    }
  }
}

const RECEIPTS_COL = "aegislens_receipts";

/**
 * Saves strictly anonymized Zero-URL threat receipt to /aegislens_receipts/{id}.
 * Enforced by hardened firestore.rules rejecting any raw URLs, emails, or page text.
 */
export async function saveThreatReceipt(receipt) {
  return addDoc(collection(db, RECEIPTS_COL), {
    ...receipt,
    at: serverTimestamp(),
  });
}

export async function loadThreatReceipts(sessionId) {
  const q = query(
    collection(db, RECEIPTS_COL),
    where("sessionId", "==", sessionId),
    orderBy("at", "desc"),
    limit(8)
  );
  const snap = await getDocs(q);
  return snap.docs.map((d) => ({ id: d.id, ...d.data() }));
}
