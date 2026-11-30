# AegisLens

[![Demo Video](https://img.shields.io/badge/Demo_Video-YouTube-FF0000?logo=youtube)](https://youtu.be/l6-0fIWru_8)

**Real-Time Multimodal Accessibility & Scam/Phishing Guardian across Chrome Web + Installable Chrome MV3 Side Panel Extension.**

Built for **#BuildHybridAI 2026** using **Chrome Built-in AI (Gemini Nano 4)** and **Firebase AI Logic Hybrid Inference** (`ONLY_ON_DEVICE` local sentinel + user-approved `ONLY_IN_CLOUD` `gemini-4-hydrogen` / `gemini-4-neon` forensic escalation).

## Why Hybrid AI Is Essential Here

Continuous scam detection and accessibility reading aids inspect every SMS, email, checkout fine print, browser pop-up, and medical discharge page a user encounters. Sending every page to a cloud LLM creates three unacceptable failures:

1. **Browsing Surveillance:** Streaming raw URLs, personal emails, banking notices, and hospital discharge instructions to remote servers exposes a person's entire browsing life.
2. **Prohibitive Cloud Cost:** Polling cloud models on 1,000 continuous page visits burns unnecessary API budget even when 96% of pages are benign or handled locally.
3. **Accessibility Latency:** Older adults, low-vision readers, and people encountering scareware pop-ups need instant calm guidance in `<150ms`, not a spinner waiting on a remote round-trip.

**AegisLens solves all three by splitting inference across the privacy & cost boundary:**

| Stage | Runtime | Firebase AI Logic Mode | Privacy, Latency & Cost |
| :--- | :--- | :--- | :--- |
| **1. Always-On Local Sentinel** | Browser — Chrome Built-in AI **Gemini Nano 4** + deterministic scam/dark-pattern/readability engine (`scanContentLocally`) | `InferenceMode.ONLY_ON_DEVICE` (`responseConstraint: SENTINEL_NANO_SCHEMA`, explicit `en` I/O options for zero console warnings) | **`$0.00` cloud cost · `<150ms` · `0 B` browsing history uploaded** |
| **2. 1-Click Cognitive & Low-Vision Accessibility** | Browser — 100% local plain-language engine + Dyslexia Easy-Read Mode + Daylight/Nightshift High-Contrast + Web Speech API Read-Aloud | On-device only (zero network) | **Grade 14+ jargon -> Grade 6 Easy-Read bullets & glossary locally** |
| **3. Zero-URL Wiretap Guard** | Browser — `scrubThreatSignals()` + `verifyZeroUrlWire()` + WebCrypto `SHA-256` | Local gate before any cloud call | **Strips every raw URL, email, phone, IBAN, national ID & raw page text (`0 B` raw URL/PII on wire)** |
| **4. User-Approved Cloud Forensic Escalation** | Cloud — `gemini-4-hydrogen` / `gemini-4-neon` via Firebase AI Logic + App Check + Remote Config (+ paid `@google/genai` `/api/hybrid-gemini` relay fallback) | `InferenceMode.ONLY_IN_CLOUD` (or `ONLY_ON_DEVICE` local mode) | **Produces Attack Playbook + Safe-Action Checklist + Multilingual Family-Caregiver Alert Card (`EN` / `AR` / `ES`)** |
| **5. Zero-URL Threat Receipt** | Cloud Firestore `/aegislens_receipts/{id}` | Hardened `firestore.rules` | **Append-only counts + `wireGuard == 'zero_url_pass'` + SHA-256 only; rejects raw URLs, emails & page text** |

## Key Features

- **High-Trust Civic Guardian UI:** Defaults to **Daylight High-Contrast (`data-theme="day"`)** with a persistent **Nightshift Shield (`data-theme="night"`)** toggle (`#themeToggle`, anti-flash `<head>` boot script), **Dyslexia-Friendly Easy-Read Mode (`#dyslexiaToggle`)**, and **Live Web Speech API Read-Aloud (`#btnReadAloud`)**.
- **6 Realistic Interactive Presets:**
  - `BANK-01`: Urgent Bank KYC Account Suspension SMS (`PHISHING_LURE`)
  - `DOC-02`: Spoofed DocuSign Wire Invoice Redirect (`BEC_WIRE_FRAUD`)
  - `TRAP-03`: Dark-Pattern Hidden Auto-Renewal Checkout Clause (`DARK_PATTERN`)
  - `TECH-04`: Elderly Windows Defender Support Pop-Up Scam (`TECH_SUPPORT_SCAM`)
  - `MED-05`: Dense Post-Op Hospital Discharge Instructions (`ACCESSIBILITY_SAFE` — zero false positive, triggers local 6th-grade Easy-Read simplification & medical glossary)
  - `ARAB-06`: Arabic-English Emirates Post / Customs Fee Link Lure (`BILINGUAL_DELIVERY_SCAM`)
- **1-Click 10-Vector Adversarial Stress Test:** Verifies `10/10 Caught On-Device · 0 B Browsing History Uploaded` and `10/10 Zero-URL Wire Guard PASS` across punycode homographs, BEC IBAN fraud, roach-motel checkout traps, AnyDesk scareware, bilingual customs lures, and crypto seed drains.
- **Live Outbound Wiretap + SHA-256 Proof & Certificate Export:** Displays the exact structural brief that crosses the wire, its WebCrypto SHA-256 digest, and exports a downloadable JSON Threat Certificate (`aegislens.zero-url-certificate/v1`).
- **Interactive `firestore.rules` 8-Vector Evaluator & Cost/Latency SVG Benchmark:** Runs 8 security test vectors (`7/7` URL/text/email/map-smuggling/tamper attacks denied, `1/1` clean zero-URL receipt allowed) alongside an interactive SVG chart comparing 1,000 continuous hybrid scans against cloud-only polling.
- **Installable Chrome Manifest V3 Side Panel Extension (`extension/dist/`):** Shares the exact same `src/aegis-core.js` and `src/firebase.js` modules, adds a right-click **"Scan Selection with AegisLens (On-Device)"** context menu, and scans any live webpage selection directly in Chrome's Side Panel.

## Firebase Products & Runtime Integration

| Firebase Product | Role in AegisLens | Source |
| :--- | :--- | :--- |
| **Firebase AI Logic** (`firebase/ai`) | Hybrid `getGenerativeModel` with `InferenceMode.ONLY_ON_DEVICE` (Gemini Nano 4 JSON schema) and `InferenceMode.ONLY_IN_CLOUD` (`gemini-4-hydrogen` / `gemini-4-neon`) + `InferenceSource` verification | [`src/firebase.js`](src/firebase.js), [`src/main.js`](src/main.js) |
| **Firebase App Check** (`firebase/app-check`) | Lazy reCAPTCHA Enterprise attestation activated only on user-approved cloud escalations (keeps local scans 100% zero-network) | [`src/firebase.js`](src/firebase.js) |
| **Firebase Remote Config** (`firebase/remote-config`) | Live policy controls for `aegislens_cloud_model`, `aegislens_escalation_threshold`, `aegislens_default_caregiver_lang`, and `aegislens_max_chars` | [`src/firebase.js`](src/firebase.js), [`remoteconfig.template.json`](remoteconfig.template.json) |
| **Cloud Firestore** (`firebase/firestore`) | Append-only Zero-URL Threat Receipts at `/aegislens_receipts/{id}` with hardened `firestore.rules` rejecting raw URLs, emails, and page text | [`firestore.rules`](firestore.rules), [`src/firebase.js`](src/firebase.js) |

## Development Workflow (Antigravity + Firebase Agent Skills)

AegisLens was architected and verified using **Antigravity** together with **Firebase Agent Skills** conventions for Firebase AI Logic hybrid routing, App Check lazy initialization, Remote Config policy templates, hardened Firestore security rules (`keys().hasOnly(...)` + per-field integer bounds), and Vite + Vitest dual-target Web & Chrome MV3 bundling.

## Run Locally & Test

```bash
npm install
npm test          # 55 Vitest unit, Zero-URL wiretap, adversarial & Firestore rules parity tests
npm run dev       # http://localhost:5173
npm run build     # Builds static production web app to docs/ (Vercel & GitHub Pages ready)
npm run build:ext # Builds installable Chrome MV3 Side Panel extension to extension/dist/
```

### Paid `@google/genai` Cloud Fallback Relay (Optional on Vercel)

For production Vercel deployments, set `GEMINI_API_KEY` as a server-side environment variable (never commit API keys to git). [`api/hybrid-gemini.js`](api/hybrid-gemini.js) provides an authenticated server-side `@google/genai` fallback relay when Firebase Spark quota throttles cloud escalations.

## Install the Chrome MV3 Side Panel Extension

1. Run `npm run build:ext` (builds into `extension/dist/`).
2. Open `chrome://extensions` in Google Chrome.
3. Enable **Developer mode** (top-right toggle).
4. Click **Load unpacked** and select `extension/dist/`.
5. Highlight any text on any webpage and right-click **Scan Selection with AegisLens (On-Device)**, or click the **AegisLens** toolbar icon to open the Guardian Side Panel.

## Project Layout

```text
index.html                    Daylight High-Contrast Civic Guardian UI (3 tabs + accessibility controls)
src/aegis-core.js             100% local threat sentinel, Easy-Read engine, Zero-URL scrubber, wiretap guard, 10-vector & 8-vector suites
src/firebase.js               Firebase AI Logic hybrid models, lazy App Check, Remote Config, Firestore receipts
src/firebase-config.js        Firebase project web configuration (non-secret client identifiers)
src/main.js                   Web application controller, Web Speech API Read-Aloud, inline SVG benchmark
src/style.css                 Daylight High-Contrast + Nightshift Shield + Dyslexia Easy-Read CSS design system
api/hybrid-gemini.js          Serverless @google/genai paid fallback relay (reads process.env.GEMINI_API_KEY)
extension/                    Installable Chrome MV3 Side Panel Extension (manifest, service worker, sidepanel, icons)
tests/aegislens.test.js       Comprehensive Vitest suite covering all presets, Zero-URL guard, adversarial & rules parity
firestore.rules               Hardened Zero-URL security rules for /aegislens_receipts/{id}
remoteconfig.template.json    Firebase Remote Config policy template
vercel.json                   Vercel deployment config (outputDirectory: docs)
```

## License

Apache-2.0 — see [`LICENSE`](LICENSE).
