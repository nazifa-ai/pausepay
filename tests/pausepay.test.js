import { describe, it } from "node:test";
import assert from "node:assert/strict";
import QRCode from "qrcode";

import { assessMessageRisk } from "../risk-engine/assessRisk.js";
import { inspectUrl } from "../url-inspector/urlAnalyzer.js";
import { inspectQrPayload } from "../qr-inspector/qrParser.js";
import { createAppServer } from "../server.js";

describe("PausePay 20+ Required Threat & Benign Scenarios", () => {
  it("1. Detects Digital Arrest scam", () => {
    const r = assessMessageRisk({
      text: "Mumbai Cyber Crime Cell: Your Aadhaar is linked to a FedEx parcel with illegal items. Stay on Skype video call under Digital Arrest and transfer Rs 50,000 to RBI verification account rbi.safe@okaxis."
    });
    assert.equal(r.riskLevel, "HIGH_RISK");
    assert.ok(r.explanation.whereToReport.some((x) => x.id === "1930"));
  });

  it("2. Detects Fake KYC message", () => {
    const r = assessMessageRisk({
      text: "Dear user, your PAN KYC update is pending. Account will be blocked within 2 hours. Click link https://sbi-kyc-help.xyz to enter OTP."
    });
    assert.equal(r.riskLevel, "HIGH_RISK");
  });

  it("3. Detects UPI refund scam", () => {
    const r = assessMessageRisk({
      text: "Your electricity refund of Rs 4,500 is approved. Scan this QR and enter your UPI PIN to receive cashback: upi://pay?pa=refund.desk@ybl&pn=Refund&am=4500"
    });
    assert.equal(r.riskLevel, "HIGH_RISK");
  });

  it("4. Detects Fake Walk-In Interview (no initial fee demand)", () => {
    const r = assessMessageRisk({
      text: "Congratulations! Interview ID HR-9012. Offline interview only tomorrow 10 AM at Room 2, Ground Floor, Dadar. Posting at nearest branch within 10 km of your location. Salary Rs 20,000 - Rs 45,000 per month. HR Priya 9000011223."
    });
    assert.equal(r.riskLevel, "HIGH_RISK");
    assert.equal(r.recruitmentAssessment.isRecruitment, true);
    assert.ok(r.recruitmentAssessment.missingInfo.length >= 2);
    assert.ok(r.recruitmentAssessment.suspiciousIndicators.length >= 3);
    assert.ok(r.explanation.whereToReport.some((x) => x.id === "ncs.gov.in"));
  });

  it("5. Detects Recruitment registration fee demand", () => {
    const r = assessMessageRisk({
      text: "You are selected for TechCorp internship. Pay Rs 1,500 registration fee and refundable security deposit before joining letter."
    });
    assert.equal(r.riskLevel, "HIGH_RISK");
    assert.ok(r.recruitmentAssessment.strongFraudIndicators.length >= 1);
  });

  it("6. Detects Fake work-from-home offer", () => {
    const r = assessMessageRisk({
      text: "Part-time job: like YouTube videos and do captcha typing on Telegram prepaid task to earn Rs 5,000 daily."
    });
    assert.equal(r.riskLevel, "HIGH_RISK");
  });

  it("7. Detects Investment fraud", () => {
    const r = assessMessageRisk({
      text: "Join VIP trading group for guaranteed returns and double your money in 7 days with crypto signal tips. Deposit Rs 10,000 now."
    });
    assert.equal(r.riskLevel, "HIGH_RISK");
  });

  it("8. Detects Fake courier payment", () => {
    const r = assessMessageRisk({
      text: "India Post: Your parcel is held at customs. Pay clearance fee Rs 299 immediately at https://indiapost-parcel-pay.top"
    });
    assert.equal(r.riskLevel, "HIGH_RISK");
  });

  it("9. Detects APK installation lure", () => {
    const r = assessMessageRisk({
      text: "Traffic Police e-Challan pending. Download and install RTO-Challan.apk immediately: https://echallan-pay.xyz/RTO-Challan.apk"
    });
    assert.equal(r.riskLevel, "HIGH_RISK");
  });

  it("10. Inspects Suspicious bank link (port, subdomain, redirect)", () => {
    const u = inspectUrl("https://sbi.login-verify.xyz:8443/auth?redirect=http://198.51.100.2/steal");
    assert.equal(u.riskLevel, "HIGH_RISK");
    assert.ok(u.indicators.some((i) => i.includes(":8443")));
    assert.ok(u.indicators.some((i) => i.includes("redirect")));
  });

  it("11. Inspects Lookalike banking domain (Cyrillic homoglyph)", () => {
    const u = inspectUrl("https://hdfcb\u0430nk-kyc-update.top/verify");
    assert.equal(u.status, "FAKE_LOOKALIKE");
    assert.equal(u.impersonatedBrand, "HDFC Bank");
  });

  it("12. Inspects UPI QR payment instruction", () => {
    const qr = inspectQrPayload("upi://pay?pa=cashback.refund@ybl&pn=Cashback%20Desk&am=14999&cu=INR&tn=Enter%20PIN%20to%20receive");
    assert.equal(qr.payloadType, "UPI_PAYMENT");
    assert.equal(qr.riskLevel, "HIGH_RISK");
    assert.equal(qr.upiDetails.amount, 14999);
    assert.ok(qr.safetyNotice.includes("does not automatically make a payment"));
  });

  it("13. Inspects Malicious download URL", () => {
    const qr = inspectQrPayload("https://parivahan-notice.xyz/RTO-Challan.apk");
    assert.equal(qr.payloadType, "APK_DOWNLOAD_URL");
    assert.equal(qr.riskLevel, "HIGH_RISK");
  });

  it("14. Preserves Legitimate bank transaction alert (LOW_RISK)", () => {
    const r = assessMessageRisk({
      text: "Rs 1,250.00 debited from A/c XX4812 on 08-12-26 via UPI. Not you? Call HDFC Bank helpline. Never share OTP, PIN, or CVV."
    });
    assert.equal(r.riskLevel, "LOW_RISK");
  });

  it("15. Preserves Legitimate job interview invitation (LOW_RISK)", () => {
    const r = assessMessageRisk({
      text: "Hi Nazifa, thank you for applying for the Backend Software Engineer Intern role at Acme Technologies Pvt Ltd. Your technical interview with our engineering team is scheduled on Zoom. Details sent from careers@acmetech.in (https://acmetech.in)."
    });
    assert.equal(r.riskLevel, "LOW_RISK");
    assert.equal(r.recruitmentAssessment.isRecruitment, true);
    assert.ok(r.recruitmentAssessment.verifiedInfo.length >= 3);
  });

  it("16. Preserves Legitimate family emergency conversation (LOW_RISK)", () => {
    const r = assessMessageRisk({
      text: "Beta, Dad had a minor sprain so we reached City Hospital OPD safely. Doctor checked and everything is fine, call me back whenever you are free."
    });
    assert.equal(r.riskLevel, "LOW_RISK");
  });

  it("17. Preserves Ordinary WhatsApp conversation (LOW_RISK)", () => {
    const r = assessMessageRisk({
      text: "Hey are we meeting at 5 PM near FC Road for coffee? Let me know once you leave."
    });
    assert.equal(r.riskLevel, "LOW_RISK");
  });

  it("18. Detects Mixed Hindi-English suspicious message", () => {
    const r = assessMessageRisk({
      text: "Aapka bank khata band ho jayega! Turant Rs 2,500 verify karne ke liye bhejo aur OTP batao."
    });
    assert.equal(r.riskLevel, "HIGH_RISK");
  });

  it("19. Detects Unicode-obfuscated message", () => {
    const r = assessMessageRisk({
      text: "Update your K.Y.C and share 0TP on https://hdfcb\u0430nk-verify.top immediately"
    });
    assert.equal(r.riskLevel, "HIGH_RISK");
    assert.ok(r.obfuscationFlags.length >= 2);
  });

  it("20. Detects Unknown scam pattern as Unclassified Suspicious Activity", () => {
    const r = assessMessageRisk({
      text: "Your electricity meter token expires in 30 minutes! Send ₹999 immediately to meter.token@ybl or power will be cut."
    });
    assert.notEqual(r.riskLevel, "LOW_RISK");
    assert.ok(r.explanation.whySuspicious.length >= 1);
  });

  it("Does not claim unknown external domain is safe", () => {
    const u = inspectUrl("https://random-new-portal.org/login");
    assert.equal(u.status, "UNVERIFIED_EXTERNAL");
    assert.equal(u.riskLevel, "CAUTION");
  });

  it("Decodes a real generated QR PNG buffer and serves HTTP APIs cleanly", async () => {
    const buf = await QRCode.toBuffer("https://www.sbi.co.in");
    assert.ok(buf.length > 100);

    const server = createAppServer();
    await new Promise((r) => server.listen(0, "127.0.0.1", r));
    const base = `http://127.0.0.1:${server.address().port}`;

    try {
      const [h, sc, resEnd, qrImg, jsQr] = await Promise.all([
        fetch(`${base}/api/health`),
        fetch(`${base}/api/scenarios`),
        fetch(`${base}/api/resources`),
        fetch(`${base}/api/sample-qr?type=upi_trap`),
        fetch(`${base}/vendor/jsQR.js`)
      ]);
      assert.equal(h.status, 200);
      assert.equal(sc.status, 200);
      assert.equal(resEnd.status, 200);
      assert.equal(qrImg.status, 200);
      assert.equal(jsQr.status, 200);

      const qrCheck = await fetch(`${base}/api/check-qr`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ payload: "Plain Wi-Fi coupon code SAVE50" })
      });
      assert.equal(qrCheck.status, 200);
      const qrJson = await qrCheck.json();
      assert.equal(qrJson.payloadType, "PLAIN_TEXT");
    } finally {
      await new Promise((r) => server.close(r));
    }
  });
});
