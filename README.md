# PausePay — Check Before You Click. Verify Before You Pay.

A privacy-first digital scam prevention assistant for everyday Indian citizens, combining a **local hybrid Machine Learning + behavioral risk engine**, **walk-in recruitment fraud detection**, **static URL & QR code inspection**, **Golden-Hour damage-control guidance**, and an **Adversarial ML Attack vs. Defense Lab**.

> Built for **PromptWars x Kotlin User Group Pune** (*"Build Solutions That Matter"*).

---

## The Problem

Digital fraud in India happens at the speed of UPI and WhatsApp:
- **Fake "Digital Arrest" & Authority Threats** (CBI / Police / Customs / TRAI impersonation)
- **UPI PIN & QR Refund Traps** (*"scan QR or enter your UPI PIN to receive cashback/refund"*)
- **Lookalike Banking & KYC Phishing** (Cyrillic homoglyph domains, `.apk` spyware, `K.Y.C` token-splitting)
- **Silent Walk-In Job & Internship Scams** (WhatsApp interview confirmations with *no* initial fee mentioned—only demanding money after candidates travel to a small office)

Most checkers either return a bare label without explanation, rely on external cloud AI APIs, or get fooled by adversarial spelling tricks.

---

## Core Philosophy

**"Don't just tell people something is suspicious. Explain why, what could happen, what the sender will ask next, and what to do right now."**

---

## Key Features

1. **Message & Recruitment Check (`Message Check`):**
   - Inspects SMS, WhatsApp forwards, job/internship invites, call transcripts, or voice dictation (`SpeechRecognition`).
   - **4-Tier Walk-In Recruitment Analyzer:** Separates *Verified Info*, *Missing Info*, *Suspicious Indicators* (e.g., *"nearest branch within 10 km"*, *"offline interview only"*, personal mobile-only HR, broad salary without role), and *Strong Fraud Indicators* (fees, security deposits, original certificate retention).
   - **Context-Aware Golden-Hour Damage Control:** If you already clicked a link, shared an OTP, sent money, or installed an `.apk`, ordered **Do Right Now / Within 1 Hour / Today** steps appear at the top.
   - **Next-Move Forecast & Ask-Back Verifier:** Predicts what the scammer will likely demand next and gives a copyable question to expose fake recruiters or impersonators.
   - **Counter-Evidence & Checker Injection Guard:** Weighs reassuring signals (official domain, standard bank anti-fraud reminders) while flagging prompt/checker-manipulation attempts.
2. **Link & QR Code Inspector (`Link & QR Check`):**
   - Decodes uploaded PNG/JPG/WebP QR images locally inside the browser using `jsQR` (with `BarcodeDetector` fallback)—never automatically opening URLs or initiating payments.
   - Parses `upi://pay` / `upi://collect` details (`pa`, `pn`, `am`, `cu`, `tn`) and checks URLs for Punycode, Unicode lookalikes, raw IPs, unusual ports, deep subdomains, shorteners, `@` tricks, redirect query params, and `.apk` downloads.
3. **Adversarial ML Lab (`Adversarial ML Lab`):**
   - Trains two models locally at startup on **4,819 labeled examples** (**4,459** real messages from the **UCI SMS Spam Collection** + **360** weighted Indian fraud/recruitment examples):
     1. **Undefended Naive Bayes** (raw unnormalized tokens)
     2. **Adversarially Normalized TF-IDF Logistic Regression** (Word + Bigram + Char-4-Gram features)
   - Demonstrates live evasion attacks (`HOMOGLYPH_SWAP`, `ZERO_WIDTH_INJECTION`, `TOKEN_SPLITTING`, `BENIGN_PADDING`, `COMBINED_EVASION`) alongside measured held-out Precision, Recall, F1, FPR, and FNR.
4. **Incident Reporting & Safety Guide (`Safety Guide`):**
   - Generates a shareable **Family Safety Message**, a plain-text **1930 / `cybercrime.gov.in` Incident Summary** (`.txt` download), and contextual links to `1930`, `cybercrime.gov.in`, `sancharsaathi.gov.in`, `ncs.gov.in`, and `stopncii.org`.

---

## Architecture & Module Map

```mermaid
flowchart LR
  Input["Message / Link / QR Payload"] --> Norm["analyzers/textNormalizer.js<br/>(Unicode, Homoglyphs, Injection Guard)"]
  Input --> URL["url-inspector/urlAnalyzer.js"]
  Input --> UPI["analyzers/upiAnalyzer.js"]
  Input --> ML["ml-engine/classifier.js<br/>(UCI + Indian TF-IDF LogReg)"]
  Norm --> Beh["detectors/categories.js & recruitmentAnalyzer.js"]
  URL & UPI & ML & Beh --> Risk["risk-engine/assessRisk.js<br/>(LOW_RISK / CAUTION / HIGH_RISK + 6-Part Output)"]
  Risk --> UI["public/ (4-Tab Light UI + Adversarial ML Lab)"]
```

| Folder / File | Purpose |
| :--- | :--- |
| `server.js` | Node.js HTTP server (`GET /api/health`, `/api/scenarios`, `/api/resources`, `/api/sample-qr`, `/api/aml-metrics`, `POST /api/check`, `/api/check-url`, `/api/check-qr`, `/api/aml-attack`) + static file serving |
| `analyzers/textNormalizer.js` | Zero-width stripping, Cyrillic/Greek homoglyph mapping, `K.Y.C`/`O.T.P` token-splitting recovery, leetspeak normalization, and checker injection guard |
| `analyzers/upiAnalyzer.js` | `upi://` URI and VPA parser catching PIN-to-receive / refund traps |
| `detectors/categories.js` | Extensible behavioral rules across Financial, Identity, Phishing, Malware/APK, Recruitment, Social Engineering, Delivery, Hinglish, and safe bank-disclaimer guards |
| `detectors/recruitmentAnalyzer.js` | 4-tier job & walk-in interview verification analyzer |
| `url-inspector/urlAnalyzer.js` | Static URL inspection (lookalike brands, Punycode, ports, subdomains, redirects, `.apk`) |
| `qr-inspector/qrParser.js` | Classifies decoded QR payloads (`WEBSITE_URL`, `UPI_PAYMENT`, `APK_DOWNLOAD_URL`, `PLAIN_TEXT`) |
| `ml-engine/dataset.js` | Loads `data/uci_sms_spam.tsv` (5,574 real messages, 80/20 split) + Indian scam/recruitment corpus |
| `ml-engine/classifier.js` | Trains Undefended Naive Bayes and Adversarial-Normalized TF-IDF Logistic Regression locally |
| `ml-engine/adversarialAttacks.js` | Evasion attack generator (`HOMOGLYPH_SWAP`, `ZERO_WIDTH_INJECTION`, `TOKEN_SPLITTING`, `BENIGN_PADDING`, `COMBINED_EVASION`) |
| `ml-engine/evaluator.js` | Computes real Precision, Recall, F1, FPR, and FNR on UCI held-out & Indian held-out splits |
| `risk-engine/assessRisk.js` | Combines all layers into `GREEN: LOW RISK`, `YELLOW: CAUTION`, or `RED: HIGH RISK` with 6-part explanation, Golden-Hour plan, Next-Move forecast, and Ask-Back question |
| `safety-guides/resources.js` | Official Indian reporting resources and anonymized demo examples |
| `tests/` | Automated unit, integration, 20+ scenario, and ML evaluation tests (`npm test`) |

---

## Dataset & Measured Evaluation Results

- **Public Dataset:** **UCI SMS Spam Collection** (`data/uci_sms_spam.tsv`, **5,574** real labeled messages: `4,459` train / `1,115` held-out test).
- **Indian Fraud & Recruitment Corpus:** `72` training messages + `25` unseen evaluation messages (`15` Indian scams across UPI, Digital Arrest, Walk-In bait, Hinglish, APK; `10` legitimate bank, job, and family messages).

Verified via `npm test` (`node --test tests/*.test.js`):
- **UCI SMS Held-Out Test (`1,115` real unseen messages):**
  - Undefended Naive Bayes: `Precision = 0.979`, `Recall = 0.897`, `F1 = 0.936`
  - Defended TF-IDF Logistic Regression (with adversarial training): `Precision = 0.938`, `Recall = 0.962`, `F1 = 0.949`
- **Indian Held-Out Clean Set (`25` unseen messages):**
  - PausePay Defended Hybrid: `TP = 15, FP = 0, TN = 10, FN = 0` (`Precision = 1.000`, `Recall = 1.000`, `F1 = 1.000`)

---

## Run Locally

Requires **Node.js >= 22**.

```bash
npm install
npm test
npm start
```

Open `http://127.0.0.1:3090`.

## Deploy to Render

This repo includes [render.yaml](render.yaml). Push this repository to GitHub, select **New -> Blueprint** (or **New -> Web Service**) in Render, connect your repository, and deploy (`npm install` / `npm start`, health check `/api/health`).
