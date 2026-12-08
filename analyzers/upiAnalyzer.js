// Analyzes upi:// payment intents and standalone UPI VPAs.
// Never initiates payments or collects PINs.

const KNOWN_UPI_HANDLES = new Set([
  "okaxis", "okhdfcbank", "okicici", "oksbi", "ybl", "ibl", "axl",
  "paytm", "ptyes", "ptaxis", "pthdfc", "ptsbi", "upi", "sbi",
  "hdfcbank", "icici", "barodampay", "kotak", "indus", "apl", "waaxis", "wahdfcbank"
]);

const SUSPICIOUS_VPA_WORDS = /(refund|cashback|reward|prize|lottery|kyc|verify|support|helpline|customs|police|cbi|rbi|claim|winner|urgent|block|custody|bail|hr\.?fee|deposit)/i;

export const UPI_QR_SAFETY_NOTICE =
  "Scanning a QR code does not automatically make a payment. Review the recipient and transaction details before authorizing anything.";

export function parseUpiUri(uri) {
  try {
    const parsed = new URL(uri);
    const params = Object.fromEntries(parsed.searchParams.entries());
    return {
      valid: true,
      vpa: params.pa || "",
      payeeName: params.pn || "Unknown recipient",
      amount: params.am ? Number(params.am) : null,
      currency: params.cu || "INR",
      note: params.tn || "",
      mode: params.mode || "",
      purpose: params.purpose || ""
    };
  } catch {
    return {
      valid: false,
      vpa: "",
      payeeName: "Unknown recipient",
      amount: null,
      currency: "INR",
      note: "",
      mode: "",
      purpose: ""
    };
  }
}

export function analyzeUpiPayloads(text) {
  const raw = String(text || "");
  const findings = [];

  // 1. upi://pay or upi://collect URIs
  const uriMatches = raw.match(/upi:\/\/(?:pay|collect)[^\s<>"')\]]+/gi) || [];
  for (const uri of uriMatches) {
    const details = parseUpiUri(uri);
    const indicators = [];
    let severityScore = 0;

    if (!details.valid) {
      indicators.push("Malformed UPI payment URI structure.");
      severityScore += 30;
    }

    const combinedContext = `${raw} ${details.note} ${details.payeeName} ${details.vpa}`;
    if (/(?:receive|get|claim|refund|cashback|reward|prize|credit|paise\s*milenge)/i.test(combinedContext)) {
      indicators.push("Deceptive payment direction: entering your UPI PIN always SENDS money out — never enter a PIN to receive money or a refund.");
      severityScore += 65;
    }

    if (SUSPICIOUS_VPA_WORDS.test(details.vpa) || SUSPICIOUS_VPA_WORDS.test(details.payeeName)) {
      indicators.push(`Recipient VPA or name ("${details.vpa || details.payeeName}") uses official/refund/verification terms often seen in impersonation.`);
      severityScore += 35;
    }

    if (!details.vpa) {
      indicators.push("Missing payee UPI ID (pa parameter).");
      severityScore += 25;
    }

    if (details.amount !== null && !Number.isNaN(details.amount) && details.amount >= 5000) {
      indicators.push(`Requests an immediate debit of ₹${details.amount.toLocaleString("en-IN")}.`);
      severityScore += 15;
    }

    findings.push({
      kind: "UPI Payment Instruction",
      raw: uri,
      ...details,
      severityScore: Math.min(100, severityScore),
      status: severityScore >= 50 ? "HIGH_RISK" : severityScore >= 20 ? "CAUTION" : "VERIFY_RECIPIENT",
      indicators: indicators.length ? indicators : ["Verify the recipient's real banking name before entering your UPI PIN."]
    });
  }

  // 2. Standalone VPA IDs (excluding standard email domains)
  const vpaMatches = raw.match(/\b[a-z0-9._-]{3,}@[a-z]{2,20}\b/gi) || [];
  for (const vpa of vpaMatches) {
    if (findings.some((f) => f.vpa?.toLowerCase() === vpa.toLowerCase())) continue;
    const [leftPart, handle] = vpa.toLowerCase().split("@");
    if (/\.(com|in|org|net|edu|gov|co\.in)$/i.test(handle)) continue;
    if (!KNOWN_UPI_HANDLES.has(handle) && !/\b(upi|pay|qr|send|transfer|bhejo|gpay|phonepe|paytm)\b/i.test(raw)) {
      continue;
    }

    const indicators = [];
    let severityScore = 15;
    if (SUSPICIOUS_VPA_WORDS.test(leftPart)) {
      indicators.push(`UPI ID "${vpa}" resembles an impersonated support, refund, or government verification handle.`);
      severityScore += 50;
    }
    if (/(?:receive|refund|cashback|reward|prize|verify|arrest|police|cbi|custody|bail|fee|deposit)/i.test(raw)) {
      indicators.push("Requests a UPI transfer under pressure, fee demand, or false promise of a refund.");
      severityScore += 35;
    }

    findings.push({
      kind: "UPI ID",
      raw: vpa,
      vpa,
      payeeName: "Unverified holder",
      amount: null,
      currency: "INR",
      note: "",
      severityScore: Math.min(100, severityScore),
      status: severityScore >= 50 ? "HIGH_RISK" : "CAUTION",
      indicators: indicators.length ? indicators : ["Confirm the recipient's verified banking name inside your UPI app before transferring."]
    });
  }

  return findings;
}
