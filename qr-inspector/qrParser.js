// Classifies and inspects decoded QR code payloads without ever opening links or initiating payments.

import { inspectUrl } from "../url-inspector/urlAnalyzer.js";
import { analyzeUpiPayloads, UPI_QR_SAFETY_NOTICE } from "../analyzers/upiAnalyzer.js";

export function inspectQrPayload(rawPayload) {
  const payload = String(rawPayload || "").trim();
  if (!payload) {
    return {
      valid: false,
      error: "No QR payload text could be decoded."
    };
  }

  let payloadType = "PLAIN_TEXT";
  let riskLevel = "CAUTION";
  const warnings = [];
  let explanation = "";
  let recommendedAction = "";
  let upiDetails = null;
  let urlDetails = null;

  if (/^upi:\/\/(?:pay|collect)/i.test(payload)) {
    payloadType = "UPI_PAYMENT";
    const parsedList = analyzeUpiPayloads(payload);
    upiDetails = parsedList[0] || null;

    if (upiDetails) {
      warnings.push(...upiDetails.indicators);
      riskLevel = upiDetails.status === "HIGH_RISK" ? "HIGH_RISK" : "CAUTION";
      explanation = `${UPI_QR_SAFETY_NOTICE} This QR encodes a UPI payment instruction to "${upiDetails.payeeName}" (${upiDetails.vpa || "missing UPI ID"})${upiDetails.amount ? ` for ₹${upiDetails.amount.toLocaleString("en-IN")}` : ""}.`;
      recommendedAction = riskLevel === "HIGH_RISK"
        ? "Do NOT enter your UPI PIN. You never scan a QR code or enter a PIN to receive money or refunds."
        : "Confirm the recipient's real name and exact amount before authorizing in your UPI app.";
    }
  } else if (/^(?:https?:\/\/|www\.)/i.test(payload)) {
    const inspected = inspectUrl(payload);
    urlDetails = inspected;
    if (inspected.indicators.some((i) => i.includes(".apk"))) {
      payloadType = "APK_DOWNLOAD_URL";
    } else {
      payloadType = "WEBSITE_URL";
    }
    warnings.push(...inspected.indicators);
    riskLevel = inspected.riskLevel;
    explanation = payloadType === "APK_DOWNLOAD_URL"
      ? "This QR points to an Android .apk or executable file download instead of a normal web page."
      : `This QR opens external website "${inspected.hostname}".`;
    recommendedAction = riskLevel === "HIGH_RISK"
      ? "Do NOT open this link or install any downloaded file."
      : riskLevel === "LOW_RISK"
        ? "Domain matches a known official site, though you should still check the full URL before logging in."
        : "Verify who created this QR code before opening the website or entering any credentials.";
  } else if (/^(?:WIFI:|BEGIN:VCARD|MATMSG:|SMSTO:|TEL:)/i.test(payload)) {
    payloadType = "UNSUPPORTED_ACTION_FORMAT";
    riskLevel = "CAUTION";
    warnings.push("Encodes a device action (such as Wi-Fi configuration, contact card, or SMS trigger) rather than a plain link or UPI ID.");
    explanation = "Review the decoded contents carefully before letting your phone execute this action.";
    recommendedAction = "Only use device-action QR codes from sources you physically trust.";
  } else {
    payloadType = "PLAIN_TEXT";
    const upiInside = analyzeUpiPayloads(payload);
    if (upiInside.length > 0) {
      upiDetails = upiInside[0];
      warnings.push(...upiDetails.indicators);
      riskLevel = upiDetails.status === "HIGH_RISK" ? "HIGH_RISK" : "CAUTION";
    } else {
      riskLevel = "LOW_RISK";
      warnings.push("Contains plain text only (no automatic link or payment request detected).");
    }
    explanation = `${UPI_QR_SAFETY_NOTICE} Decoded content is plain text.`;
    recommendedAction = "Inspect the text below before taking any manual action.";
  }

  return {
    valid: true,
    payloadType,
    rawPayload: payload,
    riskLevel,
    safetyNotice: UPI_QR_SAFETY_NOTICE,
    warnings,
    explanation,
    recommendedAction,
    upiDetails,
    urlDetails
  };
}
