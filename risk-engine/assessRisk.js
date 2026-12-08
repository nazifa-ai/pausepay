// Layered contextual risk assessment engine with:
// - Text normalization + checker injection guard
// - Hybrid ML (Adversarial-Normalized TF-IDF Logistic Regression) + Behavioral rules
// - Counter-evidence tracking (capped; cancelled if credential/payment/injection triggers)
// - Golden-Hour damage control, Next-Move forecast, and Ask-Back verifier

import { normalizeAndInspectText } from "../analyzers/textNormalizer.js";
import { analyzeUpiPayloads } from "../analyzers/upiAnalyzer.js";
import { inspectUrl, extractUrls } from "../url-inspector/urlAnalyzer.js";
import {
  NEGATION_AND_SAFE_PATTERNS,
  BEHAVIOR_SIGNALS,
  DOMAIN_CATEGORIES
} from "../detectors/categories.js";
import { analyzeRecruitment } from "../detectors/recruitmentAnalyzer.js";
import { selectContextualResources } from "../safety-guides/resources.js";
import { classifyWithModels } from "../ml-engine/classifier.js";

function extractPhones(text) {
  const hits = String(text || "").match(/(?:\+91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}\b/g) || [];
  return [...new Set(hits.map((p) => p.trim()))];
}

function stripSafeDisclaimers(normalizedText) {
  let cleaned = normalizedText;
  for (const rx of NEGATION_AND_SAFE_PATTERNS) {
    cleaned = cleaned.replace(rx, " ");
  }
  return cleaned;
}

function buildGoldenHourPlan(alreadyHappened = "none") {
  const plans = {
    sent_money: {
      title: "Golden-Hour Damage Control — Money Already Sent",
      now: [
        "Call 1930 immediately (National Cyber Crime Helpline) to request a freeze on the recipient bank/UPI account.",
        "Call your bank's fraud desk and block your UPI ID / debit card temporarily."
      ],
      withinHour: [
        "Save the UTR / Transaction Reference ID, scammer UPI ID, phone number, and screenshots.",
        "Submit a formal complaint at cybercrime.gov.in with all transaction screenshots."
      ],
      today: [
        "Visit your bank branch with the cybercrime acknowledgment receipt to initiate a chargeback/dispute.",
        "Inform family members so the scammer cannot target anyone else using your name."
      ]
    },
    shared_otp: {
      title: "Golden-Hour Damage Control — OTP / PIN / CVV Shared",
      now: [
        "Call your bank right now to freeze netbanking, UPI, and debit/credit cards.",
        "Change your UPI PIN and banking login password from a clean device immediately."
      ],
      withinHour: [
        "Check recent bank statements and mini-statements for any unauthorized debits.",
        "If money was debited, call 1930 and file on cybercrime.gov.in right away."
      ],
      today: [
        "Turn on SMS and email transaction alerts for every debit over ₹1.",
        "Update passwords on any email account linked to your bank."
      ]
    },
    installed_apk: {
      title: "Golden-Hour Damage Control — Unknown .APK or Screen-Share Installed",
      now: [
        "Turn OFF Wi-Fi and Mobile Data immediately (enable Airplane Mode) to cut remote access.",
        "Uninstall the suspicious .apk app or AnyDesk / TeamViewer / QuickSupport right away."
      ],
      withinHour: [
        "From a DIFFERENT trusted phone, call your bank to temporarily freeze UPI/netbanking.",
        "Check Settings -> Accessibility and Device Admin Apps to revoke unknown permissions."
      ],
      today: [
        "Back up important photos, reset banking passwords, and monitor bank alerts closely.",
        "Report the sender number on sancharsaathi.gov.in (Chakshu) and 1930 if any loss occurred."
      ]
    },
    clicked_link: {
      title: "Golden-Hour Damage Control — Suspicious Link Opened",
      now: [
        "Close the browser tab immediately and do not enter any OTP, PIN, or card details.",
        "If you typed a password, change that password right away on the official app or website."
      ],
      withinHour: [
        "Check browser downloads to confirm no .apk or .exe file was downloaded or installed.",
        "Clear browser site data/cookies for that suspicious website."
      ],
      today: [
        "Check your bank app directly for any unexpected login or transaction notifications.",
        "Report the phishing link at cybercrime.gov.in or sancharsaathi.gov.in."
      ]
    },
    walkin_visit: {
      title: "Walk-In Interview Safety Protocol",
      now: [
        "Do NOT pay any registration, uniform, ID card, or refundable verification fee at the venue.",
        "Never hand over original marksheets, Aadhaar, PAN, or passport."
      ],
      withinHour: [
        "Share your live location and the recruiter's phone number with a family member.",
        "Ask for the company's CIN/GST number and verify it on the MCA / official company site."
      ],
      today: [
        "Report fee-demanding fake placement offices on ncs.gov.in and cybercrime.gov.in."
      ]
    }
  };
  return plans[alreadyHappened] || null;
}

function buildNextMoveAndAskBack({ matchedDomains, recruitment, upiFindings, urlFindings, detectedSignals }) {
  const domainIds = matchedDomains.map((d) => d.id);

  if (recruitment.isRecruitment) {
    return {
      nextMove:
        recruitment.strongFraudIndicators.length > 0
          ? "After receiving an initial deposit, fake recruiters typically ask for additional 'verification', 'training kit', or 'offer release' charges and then stop replying."
          : "Even if no fee is mentioned now, silent walk-in traps often invite candidates to a small office and ask for ₹1,500–₹4,000 for 'registration', 'ID card', or 'training' once they arrive.",
      askBackQuestion:
        "Before I visit or share documents, please email me the job description and interview confirmation from your official company domain email along with your registered company CIN/GST name."
    };
  }

  if (domainIds.includes("IDENTITY_IMPERSONATION") || detectedSignals.some((s) => s.id === "AUTHORITY_OR_IMPERSONATION")) {
    return {
      nextMove:
        "Fake officers or distressed callers escalate intimidation next — pushing you to stay on video call in secret and move money to a 'verification' or 'bail' account before you can verify.",
      askBackQuestion:
        "Please share your official department badge ID and station landline number. I will call the official station number listed on the government directory to verify."
    };
  }

  if (upiFindings.length > 0) {
    return {
      nextMove:
        "If you approve the request or scan the QR code and enter your UPI PIN, the amount will be debited from your bank account immediately — often followed by excuses to send a 'second verification' transfer.",
      askBackQuestion:
        "If you are sending me a refund or payment, you only need my UPI ID or mobile number — please confirm why a payment approval/PIN prompt is appearing."
    };
  }

  if (urlFindings.some((u) => u.riskLevel === "HIGH_RISK")) {
    return {
      nextMove:
        "The link will typically open a cloned login page asking for your NetBanking ID, card CVV, and OTP, or prompt you to install a harmful .apk file.",
      askBackQuestion:
        "I only check account notices inside the official bank mobile app directly. Please verify which official portal displays this notice without third-party links."
    };
  }

  if (domainIds.includes("FINANCIAL_FRAUD") || domainIds.includes("ECOMMERCE_DELIVERY")) {
    return {
      nextMove:
        "Once a small initial fee or test payment is made, scammers usually invent repeated 'tax', 'clearance', or 'unlock' charges.",
      askBackQuestion:
        "Please share the official reference number so I can verify this directly inside the official app or customer care helpline."
    };
  }

  return {
    nextMove:
      "Unsolicited urgent messages typically push for a quick tap, OTP, or small payment before you check with family or the official company.",
    askBackQuestion:
      "Can you confirm your full official identity and let me verify this through your organization's published helpline?"
  };
}

export function assessMessageRisk({ text = "", channel = "WhatsApp / SMS", sender = "", context = {} }) {
  const norm = normalizeAndInspectText(text);
  const inspectedAt = new Date().toISOString();

  const alreadyHappened = String(context.alreadyHappened || "none");
  const expecting = String(context.expecting || "none");

  // Strip safe bank disclaimers before behavior matching
  const analysisText = stripSafeDisclaimers(norm.normalized);

  const urlFindings = extractUrls(norm.original).map(inspectUrl);
  const upiFindings = analyzeUpiPayloads(norm.normalized);
  const recruitment = analyzeRecruitment(norm.normalized, sender);
  const phoneNumbers = extractPhones(`${sender} ${norm.original}`);
  const mlPredictions = classifyWithModels(norm.original);

  // Behavioral signal matching
  const detectedSignals = [];
  const highlightedPhrases = new Set(norm.triggerSpans);
  let behaviorPoints = 0;

  for (const [key, signal] of Object.entries(BEHAVIOR_SIGNALS)) {
    const matchedQuotes = [];
    for (const rx of signal.patterns) {
      const hits = analysisText.match(rx);
      if (hits && hits.length > 0) {
        hits.forEach((h) => {
          matchedQuotes.push(h.trim());
          highlightedPhrases.add(h.trim());
        });
      }
    }
    if (matchedQuotes.length > 0) {
      behaviorPoints += signal.weight;
      detectedSignals.push({
        id: key,
        label: signal.label,
        whatCouldHappen: signal.whatCouldHappen,
        matchedWords: [...new Set(matchedQuotes)].slice(0, 4)
      });
    }
  }

  // Domain classification
  const matchedDomains = [];
  for (const cat of DOMAIN_CATEGORIES) {
    if (cat.keywords.test(analysisText)) {
      matchedDomains.push({ id: cat.id, name: cat.name });
    }
  }
  if (recruitment.isRecruitment && !matchedDomains.some((d) => d.id === "RECRUITMENT_FRAUD")) {
    matchedDomains.push({ id: "RECRUITMENT_FRAUD", name: "Recruitment & Internship Fraud" });
  }
  if (recruitment.isRecruitment) {
    recruitment.triggerPhrases.forEach((p) => highlightedPhrases.add(p));
  }

  // Counter-evidence (positive trust signals — cancelled if credential/payment/injection fires)
  const counterEvidence = [];
  if (urlFindings.some((u) => u.status === "KNOWN_OFFICIAL_DOMAIN")) {
    counterEvidence.push("Links to a known official bank or government domain.");
  }
  if (/\b(?:never|do\s*not|don'?t)\s+(?:share|give)\s+(?:your\s+)?(?:otp|pin|cvv)/i.test(norm.normalized)) {
    counterEvidence.push("Includes a standard bank anti-fraud reminder not to share OTP or PIN.");
  }
  if (recruitment.isRecruitment && recruitment.verifiedInfo.length > 0) {
    counterEvidence.push(...recruitment.verifiedInfo);
  }

  // Risk calculation
  const highRiskUrl = urlFindings.some((u) => u.riskLevel === "HIGH_RISK");
  const cautionUrl = urlFindings.some((u) => u.severityPoints >= 20 && u.riskLevel === "CAUTION");
  const highRiskUpi = upiFindings.some((u) => u.status === "HIGH_RISK");
  const cautionUpi = upiFindings.some((u) => u.severityScore >= 20 && u.status === "CAUTION");
  const hasObfuscation = norm.obfuscationFlags.length > 0;
  const hasInjection = (norm.injectionFlags || []).length > 0;
  const mlStrongScam = mlPredictions.defended.scamProbability >= 0.78 && analysisText.trim().length >= 20;

  let combinedPoints = behaviorPoints;
  if (highRiskUrl) combinedPoints += 50;
  else if (cautionUrl && detectedSignals.length > 0) combinedPoints += 20;
  if (highRiskUpi) combinedPoints += 50;
  else if (cautionUpi && detectedSignals.length > 0) combinedPoints += 20;
  if (hasObfuscation) combinedPoints += 45;
  if (hasInjection) combinedPoints += 60;
  if (mlStrongScam) combinedPoints += 25;

  if (recruitment.isRecruitment) {
    if (recruitment.recruitmentRiskLevel === "HIGH_RISK") combinedPoints += 55;
    else if (recruitment.recruitmentRiskLevel === "CAUTION") combinedPoints += 25;
  }

  // Capped counter-evidence credit (0 if credential, payment, malware, or injection fires)
  const hasHardThreat =
    hasInjection ||
    highRiskUrl ||
    highRiskUpi ||
    detectedSignals.some((s) =>
      ["CREDENTIAL_SOLICITATION", "PAYMENT_OR_FEE_DEMAND", "DEVICE_TAKEOVER_LURE"].includes(s.id)
    );
  const counterCredit = hasHardThreat ? 0 : Math.min(20, counterEvidence.length * 8);
  const netPoints = Math.max(0, combinedPoints - counterCredit);

  let riskLevel = "LOW_RISK";
  if (
    hasInjection ||
    highRiskUrl ||
    highRiskUpi ||
    hasObfuscation ||
    (recruitment.isRecruitment && recruitment.recruitmentRiskLevel === "HIGH_RISK") ||
    detectedSignals.length >= 2 ||
    netPoints >= 55
  ) {
    riskLevel = "HIGH_RISK";
  } else if (
    netPoints >= 20 ||
    detectedSignals.length === 1 ||
    cautionUrl ||
    cautionUpi ||
    (recruitment.isRecruitment && recruitment.recruitmentRiskLevel === "CAUTION")
  ) {
    riskLevel = "CAUTION";
  }

  let detectedCategory = "No suspicious category triggered";
  if (riskLevel !== "LOW_RISK") {
    if (hasInjection) {
      detectedCategory = "Adversarial Checker Manipulation";
    } else if (recruitment.isRecruitment && recruitment.recruitmentRiskLevel !== "LOW_RISK") {
      detectedCategory = "Suspicious Recruitment / Walk-In Offer";
    } else if (matchedDomains.length > 0) {
      detectedCategory = matchedDomains[0].name;
    } else {
      detectedCategory = "Unclassified Suspicious Activity";
    }
  }

  const whySuspicious = [];
  detectedSignals.forEach((s) => whySuspicious.push(`${s.label} (matched: "${s.matchedWords[0]}")`));
  norm.obfuscationFlags.forEach((f) => whySuspicious.push(f.explanation));
  (norm.injectionFlags || []).forEach((f) => whySuspicious.push(f.explanation));
  urlFindings.filter((u) => u.riskLevel !== "LOW_RISK").forEach((u) => whySuspicious.push(...u.indicators));
  upiFindings.forEach((up) => whySuspicious.push(...up.indicators));
  if (recruitment.isRecruitment) {
    whySuspicious.push(...recruitment.strongFraudIndicators, ...recruitment.suspiciousIndicators);
  }
  if (mlStrongScam && whySuspicious.length === 0) {
    whySuspicious.push(
      `Trained local ML classifier flagged wording patterns commonly seen in scams (${(mlPredictions.defended.topFeatures || []).slice(0, 3).map((f) => f.feature).join(", ")}).`
    );
  }

  const uniqueWhy = [...new Set(whySuspicious)];
  const consequences = [...new Set(detectedSignals.map((s) => s.whatCouldHappen))];
  if (highRiskUrl && consequences.length === 0) {
    consequences.push("Opening lookalike links or installing .apk files can expose your banking login or SMS OTPs.");
  }
  if (highRiskUpi && consequences.length === 0) {
    consequences.push("Authorizing a deceptive UPI request or PIN prompt will deduct money from your bank account.");
  }
  if (recruitment.isRecruitment && recruitment.recruitmentRiskLevel !== "LOW_RISK") {
    consequences.push("Candidates may be pressured to pay registration/training fees or hand over sensitive identity documents.");
  }

  const whatToDo = [];
  const whatToAvoid = [];

  if (riskLevel === "HIGH_RISK") {
    whatToDo.push("Pause immediately and do not reply, click links, or transfer money.");
    whatToDo.push("Verify independently using an official app, website, or saved contact number.");
    if (recruitment.isRecruitment) whatToDo.push(...recruitment.checklist);
    whatToDo.push("If money was sent or details were shared, call 1930 or report on cybercrime.gov.in.");
    whatToAvoid.push("Do not share OTPs, UPI PINs, CVV numbers, or Aadhaar/PAN photos.");
    whatToAvoid.push("Do not install .apk files or screen-sharing apps such as AnyDesk or TeamViewer.");
  } else if (riskLevel === "CAUTION") {
    whatToDo.push("Double-check who sent this message through an official channel before acting.");
    if (recruitment.isRecruitment) whatToDo.push(...recruitment.checklist);
    whatToAvoid.push("Do not rush into paying fees, clicking unverified links, or sharing sensitive codes.");
  } else {
    whatToDo.push("No significant warning signs were found in this text, though you should still confirm unexpected requests directly.");
    whatToAvoid.push("Never share OTPs, banking PINs, or passwords with anyone.");
  }

  if (expecting === "job" && !recruitment.isRecruitment) {
    whatToDo.push("Since you are expecting job updates, verify the recruiter directly on the company's official careers page or ncs.gov.in.");
  } else if (expecting === "delivery_refund") {
    whatToDo.push("Since you are expecting a parcel or refund, track order status only inside the shopping app—never through SMS payment links.");
  }

  const domainIds = matchedDomains.map((d) => d.id);
  const reportingResources = selectContextualResources(domainIds);
  const goldenHourPlan = buildGoldenHourPlan(alreadyHappened);
  const { nextMove, askBackQuestion } = buildNextMoveAndAskBack({
    matchedDomains,
    recruitment,
    upiFindings,
    urlFindings,
    detectedSignals
  });

  const tierLabels = {
    LOW_RISK: "GREEN: LOW RISK",
    CAUTION: "YELLOW: CAUTION",
    HIGH_RISK: "RED: HIGH RISK"
  };

  const headlineMap = {
    HIGH_RISK: `High Risk — ${detectedCategory}`,
    CAUTION: `Caution — ${detectedCategory}`,
    LOW_RISK: "Low Risk — No major warning signs found"
  };

  const summaryMap = {
    HIGH_RISK: "Multiple warning signs or dangerous requests were detected. Pause and verify independently before tapping or paying.",
    CAUTION: "Some unverified or unusual signals were found. Confirm the sender and purpose before taking action.",
    LOW_RISK: "No significant suspicious indicators were detected in this message."
  };

  const familySafetyMessage = [
    `PausePay Safety Note (${tierLabels[riskLevel]}):`,
    `Category: ${detectedCategory}`,
    uniqueWhy[0] ? `Why flagged: ${uniqueWhy[0]}` : "Please double-check before clicking links or paying.",
    riskLevel === "HIGH_RISK"
      ? "Please do NOT click the link, share OTP/PIN, or send any money. If targeted, call 1930 or visit cybercrime.gov.in."
      : "Verify directly through an official app or saved number before acting."
  ].join("\n");

  const incidentSummary = [
    `PAUSEPAY INCIDENT SUMMARY`,
    `Time: ${inspectedAt}`,
    `Channel: ${channel} | Sender: ${sender || "Not provided"}`,
    `Classification: ${tierLabels[riskLevel]}`,
    `Suspected Category: ${detectedCategory}`,
    phoneNumbers.length ? `Phone Numbers: ${phoneNumbers.join(", ")}` : "",
    urlFindings.length ? `Links: ${urlFindings.map((u) => u.url).join(", ")}` : "",
    upiFindings.length ? `UPI Details: ${upiFindings.map((u) => u.vpa || u.raw).join(", ")}` : "",
    uniqueWhy.length ? `Detected Indicators:\n- ${uniqueWhy.join("\n- ")}` : "",
    `Recommended Actions:\n- ${whatToDo.join("\n- ")}`,
    `\nOriginal Content:\n${norm.original}`
  ].filter(Boolean).join("\n");

  return {
    inspectedAt,
    channel,
    sender: sender || "Not provided",
    riskLevel,
    tierLabel: tierLabels[riskLevel],
    detectedCategory,
    headline: headlineMap[riskLevel],
    summary: summaryMap[riskLevel],
    goldenHourPlan,
    nextMoveForecast: nextMove,
    askBackQuestion,
    counterEvidence,
    explanation: {
      whatWasDetected: detectedCategory,
      triggeringEvidence: [...highlightedPhrases],
      whySuspicious: uniqueWhy.length ? uniqueWhy : ["No significant suspicious indicators detected."],
      whatCouldHappen: consequences.length ? consequences : ["Always stay cautious with unsolicited links or payment requests."],
      whatToDo,
      whatToAvoid,
      whereToReport: reportingResources
    },
    recruitmentAssessment: recruitment,
    urlFindings,
    upiFindings,
    obfuscationFlags: norm.obfuscationFlags,
    injectionFlags: norm.injectionFlags || [],
    phoneNumbers,
    mlInsights: mlPredictions,
    familySafetyMessage,
    incidentSummary
  };
}
