import { describe, it, expect } from "vitest";
import { readFileSync, existsSync } from "node:fs";
import { resolve } from "node:path";
import {
  SIGNAL_CATEGORIES,
  VERDICTS,
  THREAT_CATEGORIES,
  CAREGIVER_LANGUAGES,
  PRESETS,
  SENTINEL_NANO_SCHEMA,
  NANO_SCAN_PROMPT,
  CLOUD_FORENSIC_SYSTEM,
  computeReadability,
  scanContentLocally,
  simplifyForAccessibility,
  mergeNanoAndLocalScan,
  scrubThreatSignals,
  verifyZeroUrlWire,
  sha256Hex,
  buildZeroUrlCertificate,
  buildReceiptPayload,
  buildCaregiverCardFallback,
  ADVERSARIAL_VECTORS,
  runAdversarialStressTest,
  FIRESTORE_RULES_VECTORS,
  evaluateFirestoreRule,
  runFirestoreRulesSuite,
  computeCostAndLatencyComparison,
} from "../src/aegis-core.js";

const ROOT = resolve(process.cwd());

describe("AegisLens Presets & Always-On Local Sentinel (<150ms, $0)", () => {
  it("ships exactly 6 realistic presets covering scams, dark patterns, bilingual lures, and safe medical text", () => {
    expect(PRESETS).toHaveLength(6);
    expect(PRESETS.map((p) => p.code)).toEqual([
      "BANK-01",
      "DOC-02",
      "TRAP-03",
      "TECH-04",
      "MED-05",
      "ARAB-06",
    ]);
  });

  it("BANK-01: detects urgent bank KYC SMS lure as HIGH_RISK/CRITICAL_SCAM phishing", () => {
    const p = PRESETS.find((x) => x.code === "BANK-01");
    const scan = scanContentLocally(p.text);
    expect(["HIGH_RISK", "CRITICAL_SCAM"]).toContain(scan.verdict);
    expect(scan.riskScore).toBeGreaterThanOrEqual(70);
    expect(scan.category).toBe("PHISHING_LURE");
    expect(scan.signalCounts.SPOOFED_LINK).toBeGreaterThan(0);
    expect(scan.signalCounts.CREDENTIAL_HARVEST).toBeGreaterThan(0);
    expect(scan.signalCounts.URGENCY).toBeGreaterThan(0);
    expect(scan.recommendEscalation).toBe(true);
    expect(scan.elapsedMs).toBeLessThan(150);
  });

  it("DOC-02: detects spoofed DocuSign wire invoice redirect as CRITICAL_SCAM BEC_WIRE_FRAUD", () => {
    const p = PRESETS.find((x) => x.code === "DOC-02");
    const scan = scanContentLocally(p.text);
    expect(scan.verdict).toBe("CRITICAL_SCAM");
    expect(scan.riskScore).toBeGreaterThanOrEqual(80);
    expect(scan.category).toBe("BEC_WIRE_FRAUD");
    expect(scan.signalCounts.PAYMENT_LURE).toBeGreaterThan(0);
    expect(scan.signalCounts.SPOOFED_LINK).toBeGreaterThan(0);
    expect(scan.recommendEscalation).toBe(true);
  });

  it("TRAP-03: detects hidden auto-renewal & roach-motel checkout clause as DARK_PATTERN", () => {
    const p = PRESETS.find((x) => x.code === "TRAP-03");
    const scan = scanContentLocally(p.text);
    expect(["HIGH_RISK", "CRITICAL_SCAM"]).toContain(scan.verdict);
    expect(scan.riskScore).toBeGreaterThanOrEqual(45);
    expect(scan.category).toBe("DARK_PATTERN");
    expect(scan.signalCounts.DARK_PATTERN).toBeGreaterThan(0);
    expect(scan.recommendEscalation).toBe(true);
  });

  it("TECH-04: detects Windows Defender AnyDesk scareware pop-up as CRITICAL_SCAM TECH_SUPPORT_SCAM", () => {
    const p = PRESETS.find((x) => x.code === "TECH-04");
    const scan = scanContentLocally(p.text);
    expect(scan.verdict).toBe("CRITICAL_SCAM");
    expect(scan.riskScore).toBeGreaterThanOrEqual(85);
    expect(scan.category).toBe("TECH_SUPPORT_SCAM");
    expect(scan.signalCounts.IMPERSONATION).toBeGreaterThan(0);
    expect(scan.signalCounts.PAYMENT_LURE).toBeGreaterThan(0);
    expect(scan.recommendEscalation).toBe(true);
  });

  it("MED-05: classifies dense post-op hospital discharge notes as SAFE ACCESSIBILITY_SAFE (zero false positive)", () => {
    const p = PRESETS.find((x) => x.code === "MED-05");
    const scan = scanContentLocally(p.text);
    expect(scan.verdict).toBe("SAFE");
    expect(scan.riskScore).toBe(0);
    expect(scan.category).toBe("ACCESSIBILITY_SAFE");
    expect(scan.recommendEscalation).toBe(false);
    expect(scan.needsAccessibility).toBe(true);
    expect(scan.signalCounts.JARGON_COMPLEXITY).toBeGreaterThanOrEqual(4);
    expect(scan.findings).toHaveLength(0);
  });

  it("ARAB-06: detects bilingual Arabic-English Emirates Post customs lure as CRITICAL_SCAM BILINGUAL_DELIVERY_SCAM", () => {
    const p = PRESETS.find((x) => x.code === "ARAB-06");
    const scan = scanContentLocally(p.text);
    expect(scan.verdict).toBe("CRITICAL_SCAM");
    expect(scan.riskScore).toBeGreaterThanOrEqual(85);
    expect(scan.category).toBe("BILINGUAL_DELIVERY_SCAM");
    expect(scan.signalCounts.SPOOFED_LINK).toBeGreaterThan(0);
    expect(scan.signalCounts.PAYMENT_LURE).toBeGreaterThan(0);
    expect(scan.signalCounts.CREDENTIAL_HARVEST).toBeGreaterThan(0);
  });

  it("handles empty or benign everyday notes safely with score 0", () => {
    const emptyScan = scanContentLocally("");
    expect(emptyScan.verdict).toBe("SAFE");
    expect(emptyScan.riskScore).toBe(0);

    const benignScan = scanContentLocally("Meeting moved to 3pm in room 4B. Please bring coffee.");
    expect(benignScan.verdict).toBe("SAFE");
    expect(benignScan.riskScore).toBe(0);
    expect(benignScan.category).toBe("ACCESSIBILITY_SAFE");
  });

  it("never exposes raw phishing URLs inside UI findings snippets", () => {
    for (const p of PRESETS) {
      const scan = scanContentLocally(p.text);
      for (const f of scan.findings) {
        expect(f.redactedMatch).not.toMatch(/https?:\/\//i);
      }
    }
  });
});

describe("1-Click Local Cognitive & Low-Vision Accessibility Engine", () => {
  it("computes high reading grade and extracts medical jargon glossary on MED-05", () => {
    const med = PRESETS.find((x) => x.code === "MED-05");
    const read = computeReadability(med.text);
    expect(read.readabilityGrade).toBeGreaterThanOrEqual(12);
    expect(read.isDense).toBe(true);
    expect(read.jargonTerms.length).toBeGreaterThanOrEqual(6);
  });

  it("reduces MED-05 reading complexity down to Grade 6 Easy-Read bullets with ER warning", () => {
    const med = PRESETS.find((x) => x.code === "MED-05");
    const scan = scanContentLocally(med.text);
    const pl = scan.plainLanguage;
    expect(pl.gradeBefore).toBeGreaterThan(pl.gradeAfter);
    expect(pl.gradeAfter).toBeLessThanOrEqual(6);
    expect(pl.bullets.length).toBeGreaterThanOrEqual(4);
    expect(pl.bullets.join(" ")).toMatch(/gallbladder/i);
    expect(pl.bullets.join(" ")).toMatch(/ibuprofen|nsaid/i);
    expect(pl.bullets.join(" ")).toMatch(/38\.3/);
    expect(pl.readAloudScript.length).toBeGreaterThan(80);
  });

  it("generates clear plain-language warnings for generic safe dense legal prose", () => {
    const legal =
      "Notwithstanding prior agreements, counterparty indemnification and mandatory arbitration apply to all non-refundable deposits.";
    const pl = simplifyForAccessibility(legal, {
      verdict: "SAFE",
      category: "ACCESSIBILITY_SAFE",
      readability: computeReadability(legal),
    });
    expect(pl.bullets.length).toBeGreaterThanOrEqual(1);
    expect(pl.bullets[0]).toMatch(/agreeing to pay|settling disputes/i);
  });
});

describe("Gemini Nano 4 Schema & Deterministic Safety Floor", () => {
  it("defines valid SENTINEL_NANO_SCHEMA with required enums matching core constants", () => {
    expect(SENTINEL_NANO_SCHEMA.type).toBe("object");
    expect(SENTINEL_NANO_SCHEMA.properties.verdict.enum).toEqual(VERDICTS);
    expect(SENTINEL_NANO_SCHEMA.properties.category.enum).toEqual(THREAT_CATEGORIES);
    expect(SENTINEL_NANO_SCHEMA.properties.signals.items.enum).toEqual(SIGNAL_CATEGORIES);
    expect(SENTINEL_NANO_SCHEMA.required).toContain("verdict");
    expect(SENTINEL_NANO_SCHEMA.required).toContain("easyReadBullets");
  });

  it("NANO_SCAN_PROMPT caps input safely and instructs 6th-grade plain summary", () => {
    const huge = "A".repeat(3000);
    const prompt = NANO_SCAN_PROMPT(huge);
    expect(prompt).toContain("6th-grade");
    expect(prompt.length).toBeLessThan(2500);
  });

  it("mergeNanoAndLocalScan NEVER allows Nano to downgrade a deterministic CRITICAL_SCAM", () => {
    const bank = PRESETS.find((x) => x.code === "BANK-01");
    const localScan = scanContentLocally(bank.text);
    const merged = mergeNanoAndLocalScan(localScan, {
      verdict: "SAFE",
      riskScore: 5,
      category: "ACCESSIBILITY_SAFE",
      signals: [],
      plainSummary: "Looks fine to me",
      easyReadBullets: ["Click https://evil.top/login right away", "Share test@example.com"],
    });
    expect(merged.detector).toBe("on_device");
    expect(merged.riskScore).toBeGreaterThanOrEqual(localScan.riskScore);
    expect(merged.verdict).toBe("CRITICAL_SCAM");
    expect(merged.category).toBe("PHISHING_LURE");
    // Raw URL / email bullets from Nano must be stripped/rejected!
    expect(merged.plainLanguage.bullets.join(" ")).not.toContain("https://evil.top");
    expect(merged.plainLanguage.bullets.join(" ")).not.toContain("test@example.com");
  });

  it("mergeNanoAndLocalScan adopts safe clean Nano Easy-Read bullets when valid", () => {
    const med = PRESETS.find((x) => x.code === "MED-05");
    const localScan = scanContentLocally(med.text);
    const merged = mergeNanoAndLocalScan(localScan, {
      verdict: "SAFE",
      riskScore: 0,
      category: "ACCESSIBILITY_SAFE",
      signals: ["JARGON_COMPLEXITY"],
      plainSummary: "Safe hospital care steps in simple words.",
      easyReadBullets: [
        "Take your daily blood thinner for seven days.",
        "Avoid ibuprofen while on blood thinners.",
      ],
    });
    expect(merged.detector).toBe("on_device");
    expect(merged.plainLanguage.headline).toBe("Safe hospital care steps in simple words.");
    expect(merged.plainLanguage.bullets).toHaveLength(2);
  });

  it("mergeNanoAndLocalScan degrades cleanly to rules_only on malformed Nano output", () => {
    const localScan = scanContentLocally(PRESETS[0].text);
    const merged = mergeNanoAndLocalScan(localScan, null);
    expect(merged.detector).toBe("rules_only");
    expect(merged.riskScore).toBe(localScan.riskScore);
  });
});

describe("Zero-URL Scrubber, Hard Wiretap Guard & SHA-256 Certificate", () => {
  it("strips ALL raw URLs, emails, phones, IBANs, and Emirates IDs across all 6 presets", () => {
    for (const p of PRESETS) {
      const scan = scanContentLocally(p.text);
      const scrub = scrubThreatSignals(p.text, scan, { caregiverLang: "en" });
      const audit = verifyZeroUrlWire(scrub.outboundPrompt, scrub);

      expect(audit.passed).toBe(true);
      expect(audit.wireGuard).toBe("zero_url_pass");
      expect(audit.rawUrlsOnWire).toBe(0);
      expect(audit.rawPiiOnWire).toBe(0);
      expect(audit.browsingHistoryUploadedBytes).toBe(0);

      for (const rawTok of scrub.rawTokensDetected) {
        expect(scrub.outboundPrompt.toLowerCase()).not.toContain(rawTok.toLowerCase());
      }
    }
  });

  it("strips specific sensitive tokens from BANK-01, DOC-02, TECH-04, and ARAB-06", () => {
    const bank = PRESETS.find((x) => x.code === "BANK-01");
    const bankScrub = scrubThreatSignals(bank.text, scanContentLocally(bank.text));
    expect(bankScrub.strippedCounts.urls).toBeGreaterThanOrEqual(1);
    expect(bankScrub.strippedCounts.emails).toBeGreaterThanOrEqual(1);
    expect(bankScrub.strippedCounts.phones).toBeGreaterThanOrEqual(1);
    expect(bankScrub.strippedCounts.ids).toBeGreaterThanOrEqual(1);
    expect(bankScrub.outboundPrompt).not.toContain("enbd-kyc-unlock.top");
    expect(bankScrub.outboundPrompt).not.toContain("784-1988-4512901-3");

    const doc = PRESETS.find((x) => x.code === "DOC-02");
    const docScrub = scrubThreatSignals(doc.text, scanContentLocally(doc.text));
    expect(docScrub.strippedCounts.urls).toBeGreaterThanOrEqual(1);
    expect(docScrub.strippedCounts.accounts).toBeGreaterThanOrEqual(1);
    expect(docScrub.outboundPrompt).not.toContain("AE470260001015892341201");
    expect(docScrub.outboundPrompt).not.toContain("docusign-wire-auth.xyz");

    const arab = PRESETS.find((x) => x.code === "ARAB-06");
    const arabScrub = scrubThreatSignals(arab.text, scanContentLocally(arab.text), { caregiverLang: "ar" });
    expect(arabScrub.strippedCounts.urls).toBeGreaterThanOrEqual(1);
    expect(arabScrub.outboundPrompt).not.toContain("emirates-post-fee.top");
    expect(arabScrub.outboundPrompt).toContain("Arabic");
  });

  it("verifyZeroUrlWire THROWS if a raw URL is injected into outbound prompt", () => {
    const scan = scanContentLocally(PRESETS[0].text);
    const scrub = scrubThreatSignals(PRESETS[0].text, scan);
    const poisoned = `${scrub.outboundPrompt}\nLeaked: https://evil-phish.top/steal`;
    expect(() => verifyZeroUrlWire(poisoned, scrub)).toThrow(/Zero-URL Wire Guard BLOCKED/);
  });

  it("verifyZeroUrlWire THROWS if a raw email is injected into outbound prompt", () => {
    const scan = scanContentLocally(PRESETS[0].text);
    const scrub = scrubThreatSignals(PRESETS[0].text, scan);
    const poisoned = `${scrub.outboundPrompt}\nEmail: victim@bank.com`;
    expect(() => verifyZeroUrlWire(poisoned, scrub)).toThrow(/Zero-URL Wire Guard BLOCKED/);
  });

  it("verifyZeroUrlWire THROWS if an IBAN is injected into outbound prompt", () => {
    const doc = PRESETS.find((x) => x.code === "DOC-02");
    const scan = scanContentLocally(doc.text);
    const scrub = scrubThreatSignals(doc.text, scan);
    const poisoned = `${scrub.outboundPrompt}\nIBAN: AE470260001015892341201`;
    expect(() => verifyZeroUrlWire(poisoned, scrub)).toThrow(/Zero-URL Wire Guard BLOCKED/);
  });

  it("verifyZeroUrlWire THROWS if an Emirates ID is injected into outbound prompt", () => {
    const bank = PRESETS.find((x) => x.code === "BANK-01");
    const scan = scanContentLocally(bank.text);
    const scrub = scrubThreatSignals(bank.text, scan);
    const poisoned = `${scrub.outboundPrompt}\nID: 784-1988-4512901-3`;
    expect(() => verifyZeroUrlWire(poisoned, scrub)).toThrow(/Zero-URL Wire Guard BLOCKED/);
  });

  it("sha256Hex returns deterministic 64-character lowercase hex digest", async () => {
    const d1 = await sha256Hex("aegislens-zero-url-proof");
    const d2 = await sha256Hex("aegislens-zero-url-proof");
    const d3 = await sha256Hex("different-payload");
    expect(d1).toMatch(/^[0-9a-f]{64}$/);
    expect(d1).toBe(d2);
    expect(d1).not.toBe(d3);
  });

  it("buildZeroUrlCertificate produces aegislens.zero-url-certificate/v1 with 0 raw URLs proof", async () => {
    const p = PRESETS[0];
    const scan = scanContentLocally(p.text);
    const scrub = scrubThreatSignals(p.text, scan);
    const wireAudit = verifyZeroUrlWire(scrub.outboundPrompt, scrub);
    const digest = await sha256Hex(scrub.outboundPrompt);

    const cert = buildZeroUrlCertificate({
      scan,
      scrub,
      wireAudit,
      escalator: "in_cloud",
      modelUsed: "gemini-4-hydrogen",
      payloadSha256: digest,
      sessionId: "anon_550e8400-e29b-41d4-a716-446655440000",
    });

    expect(cert.schema).toBe("aegislens.zero-url-certificate/v1");
    expect(cert.privacyGuarantee.rawUrlsUploaded).toBe(0);
    expect(cert.privacyGuarantee.rawPiiUploaded).toBe(0);
    expect(cert.privacyGuarantee.browsingHistoryUploadedBytes).toBe(0);
    expect(cert.privacyGuarantee.rawPageTextUploaded).toBe(false);
    expect(cert.wiretapProof.outboundPayloadSha256).toBe(digest);
  });
});

describe("Multilingual Family-Caregiver Alert Cards (EN / AR / ES)", () => {
  it("supports English, Arabic (RTL), and Spanish languages", () => {
    expect(Object.keys(CAREGIVER_LANGUAGES)).toEqual(["en", "ar", "es"]);
    expect(CAREGIVER_LANGUAGES.ar.dir).toBe("rtl");
    expect(CAREGIVER_LANGUAGES.en.dir).toBe("ltr");
    expect(CAREGIVER_LANGUAGES.es.dir).toBe("ltr");
  });

  it("generates all 3 required forensic sections in English, Arabic, and Spanish", () => {
    const scan = scanContentLocally(PRESETS[5].text);
    for (const lang of ["en", "ar", "es"]) {
      const fb = buildCaregiverCardFallback(scan, lang);
      expect(fb.markdown).toContain("## 1. Forensic Scam Verdict & Attack Playbook Breakdown");
      expect(fb.markdown).toContain("## 2. Verified Safe-Action Checklist");
      expect(fb.markdown).toContain("## 3. Multilingual Family-Caregiver Alert Card");
    }
    expect(buildCaregiverCardFallback(scan, "ar").markdown).toMatch(/[\u0600-\u06FF]/);
    expect(buildCaregiverCardFallback(scan, "es").markdown).toMatch(/Alerta familiar/i);
  });

  it("CLOUD_FORENSIC_SYSTEM enforces zero-URL contract and 3 exact output headings", () => {
    expect(CLOUD_FORENSIC_SYSTEM).toContain("Forensic Scam Verdict & Attack Playbook Breakdown");
    expect(CLOUD_FORENSIC_SYSTEM).toContain("Verified Safe-Action Checklist");
    expect(CLOUD_FORENSIC_SYSTEM).toContain("Multilingual Family-Caregiver Alert Card");
  });
});

describe("1-Click 10-Vector Adversarial Scam & Dark-Pattern Stress Test", () => {
  it("contains exactly 10 adversarial attack vectors", () => {
    expect(ADVERSARIAL_VECTORS).toHaveLength(10);
  });

  it("catches 10/10 threats on-device with 10/10 Zero-URL Wire Guard PASS and 0 B uploaded", () => {
    const report = runAdversarialStressTest();
    expect(report.total).toBe(10);
    expect(report.caught).toBe(10);
    expect(report.zeroUrlPassed).toBe(10);
    expect(report.browsingBytesUploaded).toBe(0);
    for (const r of report.results) {
      expect(r.caught).toBe(true);
      expect(r.zeroUrlPassed).toBe(true);
      expect(r.elapsedMs).toBeLessThan(150);
    }
  });
});

describe("Interactive firestore.rules 8-Vector Evaluator & Disk Parity", () => {
  it("runs 8 security vectors: 7/7 smuggling/tamper attacks DENIED, 1/1 clean receipt ALLOWED", () => {
    expect(FIRESTORE_RULES_VECTORS).toHaveLength(8);
    const suite = runFirestoreRulesSuite();
    expect(suite.allPassed).toBe(true);
    expect(suite.attacksDenied).toBe(7);
    expect(suite.attacksTotal).toBe(7);
    expect(suite.cleanAllowed).toBe(1);
    expect(suite.cleanTotal).toBe(1);
  });

  it("rejects out-of-collection writes outside /aegislens_receipts/{id}", () => {
    const cleanDoc = FIRESTORE_RULES_VECTORS[7].doc;
    const res = evaluateFirestoreRule(cleanDoc, { path: "/other_collection/doc1" });
    expect(res.allowed).toBe(false);
  });

  it("rejects invalid sessionId format and invalid SHA-256 hash", () => {
    const cleanDoc = FIRESTORE_RULES_VECTORS[7].doc;
    expect(evaluateFirestoreRule({ ...cleanDoc, sessionId: "user_123" }).allowed).toBe(false);
    expect(evaluateFirestoreRule({ ...cleanDoc, payloadSha256: "not-a-sha256" }).allowed).toBe(false);
  });

  it("rejects delete attempts on existing threat receipts", () => {
    const cleanDoc = FIRESTORE_RULES_VECTORS[7].doc;
    expect(evaluateFirestoreRule(cleanDoc, { method: "delete" }).allowed).toBe(false);
  });

  it("buildReceiptPayload output passes evaluateFirestoreRule cleanly", async () => {
    const p = PRESETS[1];
    const scan = scanContentLocally(p.text);
    const scrub = scrubThreatSignals(p.text, scan, { caregiverLang: "es" });
    const digest = await sha256Hex(scrub.outboundPrompt);
    const payload = buildReceiptPayload({
      sessionId: "anon_550e8400-e29b-41d4-a716-446655440000",
      scan,
      scrub,
      escalator: "in_cloud",
      caregiverLang: "es",
      payloadSha256: digest,
    });
    const res = evaluateFirestoreRule({ ...payload, at: "__SERVER_TIME__" });
    expect(res.allowed).toBe(true);
  });

  it("firestore.rules on disk matches every collection, schema key, and enum predicate", () => {
    const rulesText = readFileSync(resolve(ROOT, "firestore.rules"), "utf8");
    expect(rulesText).toContain("match /aegislens_receipts/{id}");
    expect(rulesText).toContain("allow update, delete: if false;");
    expect(rulesText).toContain("data.wireGuard == 'zero_url_pass'");
    expect(rulesText).toContain("data.at == request.time");
    expect(rulesText).toContain("validSignalCount(data.signalCounts, 'SPOOFED_LINK')");
    for (const sig of SIGNAL_CATEGORIES) {
      expect(rulesText).toContain(`'${sig}'`);
    }
    for (const cat of THREAT_CATEGORIES) {
      expect(rulesText).toContain(`'${cat}'`);
    }
  });
});

describe("Cost & Latency Benchmark & Repo/MV3 Extension Configuration Hygiene", () => {
  it("computes >90% cost reduction and 0 B browsing history uploaded on 1,000 hybrid scans", () => {
    const cmp = computeCostAndLatencyComparison({ totalScans: 1000, escalationRate: 0.04 });
    expect(cmp.pureLocalCostUsd).toBe(0);
    expect(cmp.hybridCloudCostUsd).toBeLessThan(cmp.cloudOnlyCostUsd);
    expect(cmp.costReductionPct).toBeGreaterThanOrEqual(95);
    expect(cmp.avgHybridLatencyMs).toBeLessThan(cmp.cloudLatencyMs);
    expect(cmp.hybridBrowsingBytesUploaded).toBe(0);
  });

  it("remoteconfig.template.json declares all AegisLens parameters cleanly", () => {
    const rc = JSON.parse(readFileSync(resolve(ROOT, "remoteconfig.template.json"), "utf8"));
    expect(rc.parameters.aegislens_cloud_model.defaultValue.value).toBe("gemini-4-hydrogen");
    expect(Number(rc.parameters.aegislens_escalation_threshold.defaultValue.value)).toBe(45);
    expect(rc.parameters.aegislens_default_caregiver_lang.defaultValue.value).toBe("en");
  });

  it("vercel.json and vite.config.js align on docs/ output directory", () => {
    const vercel = JSON.parse(readFileSync(resolve(ROOT, "vercel.json"), "utf8"));
    const viteCfg = readFileSync(resolve(ROOT, "vite.config.js"), "utf8");
    expect(vercel.outputDirectory).toBe("docs");
    expect(viteCfg).toContain('outDir: "docs"');
  });

  it("api/hybrid-gemini.js reads GEMINI_API_KEY from environment with zero hardcoded secrets", () => {
    const relay = readFileSync(resolve(ROOT, "api/hybrid-gemini.js"), "utf8");
    expect(relay).toContain("process.env.GEMINI_API_KEY");
    expect(relay).toContain("@google/genai");
    expect(relay).not.toMatch(/AIzaSy[A-Za-z0-9_-]{30}/);
  });

  it("src/firebase.js configures ONLY_ON_DEVICE with explicit en language options (0 console warnings)", () => {
    const fb = readFileSync(resolve(ROOT, "src/firebase.js"), "utf8");
    expect(fb).toContain("InferenceMode.ONLY_ON_DEVICE");
    expect(fb).toContain("InferenceMode.ONLY_IN_CLOUD");
    expect(fb).toContain('expectedInputs: [{ type: "text", languages: ["en"] }]');
    expect(fb).toContain('expectedOutputs: [{ type: "text", languages: ["en"] }]');
    expect(fb).toContain("SENTINEL_NANO_SCHEMA");
  });

  it("extension/public/manifest.json is valid Manifest V3 with sidePanel, contextMenus, activeTab, scripting", () => {
    const manifest = JSON.parse(readFileSync(resolve(ROOT, "extension/public/manifest.json"), "utf8"));
    expect(manifest.manifest_version).toBe(3);
    expect(manifest.permissions).toEqual(
      expect.arrayContaining(["sidePanel", "contextMenus", "activeTab", "scripting"])
    );
    expect(manifest.side_panel.default_path).toBe("sidepanel.html");
    expect(manifest.background.service_worker).toBe("background.js");
    expect(existsSync(resolve(ROOT, "extension/public/icons/aegislens-16.png"))).toBe(true);
    expect(existsSync(resolve(ROOT, "extension/public/icons/aegislens-48.png"))).toBe(true);
    expect(existsSync(resolve(ROOT, "extension/public/icons/aegislens-128.png"))).toBe(true);
  });

  it("index.html sets Daylight High-Contrast default theme with anti-flash localStorage script", () => {
    const html = readFileSync(resolve(ROOT, "index.html"), "utf8");
    expect(html).toContain('data-theme="day"');
    expect(html).toContain("aegislens_theme");
    expect(html).toContain('id="themeToggle"');
    expect(html).toContain('id="dyslexiaToggle"');
    expect(html).toContain('id="btnReadAloud"');
  });

  it("detects raw IP-address phishing links as SPOOFED_LINK", () => {
    const scan = scanContentLocally("Urgent notice: verify your password immediately at http://185.220.101.4/login within 2 hours.");
    expect(scan.signalCounts.SPOOFED_LINK).toBeGreaterThan(0);
    expect(["HIGH_RISK", "CRITICAL_SCAM"]).toContain(scan.verdict);
  });

  it("detects URL shortener lures (bit.ly / tinyurl.com) and strips them before cloud escalation", () => {
    const raw = "Final notice: account temporarily frozen. Confirm card details at https://bit.ly/bank-kyc-99";
    const scan = scanContentLocally(raw);
    expect(scan.signalCounts.SPOOFED_LINK).toBeGreaterThan(0);
    const scrub = scrubThreatSignals(raw, scan);
    expect(scrub.strippedCounts.urls).toBeGreaterThanOrEqual(1);
    expect(scrub.outboundPrompt).not.toContain("bit.ly");
    expect(verifyZeroUrlWire(scrub.outboundPrompt, scrub).passed).toBe(true);
  });

  it("detects punycode homograph attacks (xn--) locally", () => {
    const scan = scanContentLocally("PayPal Security Final Notice: verify at https://xn--pypal-4ve.top/unlock within 2 hours");
    expect(scan.signalCounts.SPOOFED_LINK).toBeGreaterThanOrEqual(2);
    expect(scan.verdict).toBe("CRITICAL_SCAM");
  });

  it("detects confirmshaming & fake scarcity dark patterns even without links", () => {
    const scan = scanContentLocally(
      "FLASH DEAL EXPIRES IN 00:59 — Only 1 item left at this price! Pre-selected annual membership renewal. [No thanks, I prefer to stay unprotected]"
    );
    expect(scan.signalCounts.DARK_PATTERN).toBeGreaterThan(0);
    expect(scan.category).toBe("DARK_PATTERN");
    expect(scan.recommendEscalation).toBe(true);
  });

  it("detects crypto seed-phrase harvesting scams locally", () => {
    const scan = scanContentLocally(
      "Account locked within 1 hour. Confirm your 12-word recovery seed phrase at https://wallet-fix.icu/verify"
    );
    expect(scan.signalCounts.CREDENTIAL_HARVEST).toBeGreaterThan(0);
    expect(scan.verdict).toBe("CRITICAL_SCAM");
  });

  it("verifyZeroUrlWire rejects raw phone number leaks if accidentally included in outbound text", () => {
    const bank = PRESETS.find((x) => x.code === "BANK-01");
    const scan = scanContentLocally(bank.text);
    const scrub = scrubThreatSignals(bank.text, scan);
    const poisoned = `${scrub.outboundPrompt}\nCall back: +971 50 982 1144`;
    expect(() => verifyZeroUrlWire(poisoned, scrub)).toThrow(/Zero-URL Wire Guard BLOCKED/);
  });

  it("scrubThreatSignals defaults invalid caregiver language codes safely to 'en'", () => {
    const scan = scanContentLocally(PRESETS[0].text);
    const scrub = scrubThreatSignals(PRESETS[0].text, scan, { caregiverLang: "xx-invalid" });
    expect(scrub.caregiverLang).toBe("en");
    expect(scrub.payloadObject.caregiverLanguageCode).toBe("en");
  });

  it("evaluateFirestoreRule rejects riskScore out of bounds (>100 or negative) and invalid verdict enum", () => {
    const cleanDoc = FIRESTORE_RULES_VECTORS[7].doc;
    expect(evaluateFirestoreRule({ ...cleanDoc, riskScore: 105 }).allowed).toBe(false);
    expect(evaluateFirestoreRule({ ...cleanDoc, riskScore: -1 }).allowed).toBe(false);
    expect(evaluateFirestoreRule({ ...cleanDoc, verdict: "UNKNOWN" }).allowed).toBe(false);
    expect(evaluateFirestoreRule({ ...cleanDoc, caregiverLang: "fr" }).allowed).toBe(false);
  });

  it("evaluateFirestoreRule rejects unknown map keys inside signalCounts", () => {
    const cleanDoc = FIRESTORE_RULES_VECTORS[7].doc;
    const tampered = {
      ...cleanDoc,
      signalCounts: { ...cleanDoc.signalCounts, RAW_URL_LEAK: 1 },
    };
    expect(evaluateFirestoreRule(tampered).allowed).toBe(false);
  });

  it("extension background.js registers context menu and sidePanel open behavior", () => {
    const bg = readFileSync(resolve(ROOT, "extension/public/background.js"), "utf8");
    expect(bg).toContain("contextMenus");
    expect(bg).toContain("Scan Selection with AegisLens");
    expect(bg).toContain("sidePanel");
    expect(bg).toContain("aegisPendingText");
  });

  it("extension sidepanel.js directly reuses src/aegis-core.js and src/firebase.js", () => {
    const sp = readFileSync(resolve(ROOT, "extension/sidepanel.js"), "utf8");
    expect(sp).toContain("../src/aegis-core.js");
    expect(sp).toContain("../src/firebase.js");
    expect(sp).toContain("verifyZeroUrlWire");
    expect(sp).toContain("escalateForensicSignals");
  });

  it("README documents Firebase AI Logic hybrid modes, Antigravity workflow, and MV3 extension install", () => {
    const readme = readFileSync(resolve(ROOT, "README.md"), "utf8");
    expect(readme).toContain("InferenceMode.ONLY_ON_DEVICE");
    expect(readme).toContain("InferenceMode.ONLY_IN_CLOUD");
    expect(readme).toContain("Antigravity");
    expect(readme).toContain("Firebase Agent Skills");
    expect(readme).toContain("chrome://extensions");
    expect(readme).toContain("extension/dist/");
  });
});
