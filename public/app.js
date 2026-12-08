const state = {
  scenarios: [],
  lastResult: null,
  recognition: null,
  isDictating: false
};

const els = {
  scenarioButtons: document.getElementById("scenarioButtons"),
  channelSelect: document.getElementById("channelSelect"),
  senderInput: document.getElementById("senderInput"),
  messageInput: document.getElementById("messageInput"),
  dictateBtn: document.getElementById("dictateBtn"),
  checkBtn: document.getElementById("checkBtn"),
  clearBtn: document.getElementById("clearBtn"),
  messageError: document.getElementById("messageError"),
  checkedTime: document.getElementById("checkedTime"),
  emptyState: document.getElementById("emptyState"),
  resultWrap: document.getElementById("resultWrap"),
  alreadyHappenedSelect: document.getElementById("alreadyHappenedSelect"),
  expectingSelect: document.getElementById("expectingSelect"),
  goldenHourBox: document.getElementById("goldenHourBox"),
  verdictBox: document.getElementById("verdictBox"),
  verdictTier: document.getElementById("verdictTier"),
  verdictCategoryPill: document.getElementById("verdictCategoryPill"),
  verdictHeadline: document.getElementById("verdictHeadline"),
  verdictSummary: document.getElementById("verdictSummary"),
  highlightedText: document.getElementById("highlightedText"),
  whyList: document.getElementById("whyList"),
  counterEvidenceWrap: document.getElementById("counterEvidenceWrap"),
  counterEvidenceList: document.getElementById("counterEvidenceList"),
  consequenceList: document.getElementById("consequenceList"),
  nextMoveText: document.getElementById("nextMoveText"),
  askBackText: document.getElementById("askBackText"),
  recruitmentBox: document.getElementById("recruitmentBox"),
  recruitmentContent: document.getElementById("recruitmentContent"),
  doList: document.getElementById("doList"),
  avoidList: document.getElementById("avoidList"),
  reportLinksList: document.getElementById("reportLinksList"),
  detailsContent: document.getElementById("detailsContent"),
  familyText: document.getElementById("familyText"),
  incidentText: document.getElementById("incidentText"),
  quickUrlInput: document.getElementById("quickUrlInput"),
  quickUrlBtn: document.getElementById("quickUrlBtn"),
  quickUrlResult: document.getElementById("quickUrlResult"),
  qrDropzone: document.getElementById("qrDropzone"),
  qrFileInput: document.getElementById("qrFileInput"),
  qrBrowseBtn: document.getElementById("qrBrowseBtn"),
  qrError: document.getElementById("qrError"),
  qrPreviewRow: document.getElementById("qrPreviewRow"),
  qrThumb: document.getElementById("qrThumb"),
  qrResultBox: document.getElementById("qrResultBox"),
  allResourcesGrid: document.getElementById("allResourcesGrid"),
  amlInputText: document.getElementById("amlInputText"),
  amlAttackSelect: document.getElementById("amlAttackSelect"),
  runAmlAttackBtn: document.getElementById("runAmlAttackBtn"),
  refreshAmlMetricsBtn: document.getElementById("refreshAmlMetricsBtn"),
  amlError: document.getElementById("amlError"),
  amlAttackResult: document.getElementById("amlAttackResult"),
  amlAttackedText: document.getElementById("amlAttackedText"),
  amlCompareGrid: document.getElementById("amlCompareGrid"),
  amlDatasetMeta: document.getElementById("amlDatasetMeta"),
  amlMetricsBody: document.getElementById("amlMetricsBody")
};

function escapeHtml(str) {
  return String(str || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function showBoxError(el, msg) {
  if (!msg) {
    el.classList.add("hidden");
    el.textContent = "";
    return;
  }
  el.textContent = msg;
  el.classList.remove("hidden");
}

function switchView(viewId, focusId = null) {
  document.querySelectorAll(".nav-tab").forEach((t) => {
    t.classList.toggle("active", t.dataset.view === viewId);
  });
  ["homeView", "messageView", "linkQrView", "amlLabView", "guideView"].forEach((id) => {
    document.getElementById(id).classList.toggle("hidden", id !== viewId);
  });
  if (viewId === "amlLabView") {
    loadAmlBenchmark();
  }
  if (focusId) {
    const target = document.getElementById(focusId);
    if (target && target.type !== "file") target.focus();
  }
}

function highlightMatches(rawText, phrases) {
  let out = escapeHtml(rawText);
  const items = [...(phrases || [])].filter((p) => p.length >= 3).sort((a, b) => b.length - a.length);
  for (const phrase of items) {
    const safe = escapeHtml(phrase).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    try {
      out = out.replace(new RegExp(safe, "gi"), (m) => `<mark class="flag-hit">${m}</mark>`);
    } catch {
      // skip invalid regex pattern
    }
  }
  return out;
}

function renderListItems(items, fallback = "None detected") {
  if (!items || items.length === 0) return `<li>${escapeHtml(fallback)}</li>`;
  return items.map((x) => `<li>${escapeHtml(x)}</li>`).join("");
}

function renderMessageResult(data) {
  state.lastResult = data;
  els.emptyState.classList.add("hidden");
  els.resultWrap.classList.remove("hidden");

  els.checkedTime.textContent = `Checked locally at ${new Date(data.inspectedAt).toLocaleTimeString()}`;

  if (data.goldenHourPlan) {
    const gh = data.goldenHourPlan;
    els.goldenHourBox.classList.remove("hidden");
    els.goldenHourBox.innerHTML = `
      <h4>${escapeHtml(gh.title)}</h4>
      <div class="gh-grid">
        <div class="gh-col"><strong>Do Right Now</strong><ul>${renderListItems(gh.now)}</ul></div>
        <div class="gh-col"><strong>Within 1 Hour</strong><ul>${renderListItems(gh.withinHour)}</ul></div>
        <div class="gh-col"><strong>Today</strong><ul>${renderListItems(gh.today)}</ul></div>
      </div>`;
  } else {
    els.goldenHourBox.classList.add("hidden");
  }

  els.verdictBox.className = `verdict-banner v-${data.riskLevel}`;
  els.verdictTier.textContent = data.tierLabel;
  els.verdictCategoryPill.textContent = data.detectedCategory;
  els.verdictHeadline.textContent = data.headline;
  els.verdictSummary.textContent = data.summary;

  const exp = data.explanation || {};
  els.highlightedText.innerHTML = highlightMatches(els.messageInput.value, exp.triggeringEvidence);
  els.whyList.innerHTML = renderListItems(exp.whySuspicious);

  if (data.counterEvidence && data.counterEvidence.length > 0) {
    els.counterEvidenceWrap.classList.remove("hidden");
    els.counterEvidenceList.innerHTML = renderListItems(data.counterEvidence);
  } else {
    els.counterEvidenceWrap.classList.add("hidden");
  }

  els.consequenceList.innerHTML = renderListItems(exp.whatCouldHappen);
  els.nextMoveText.textContent = data.nextMoveForecast || "";
  els.askBackText.textContent = data.askBackQuestion || "";

  if (data.recruitmentAssessment?.isRecruitment) {
    const rec = data.recruitmentAssessment;
    els.recruitmentBox.classList.remove("hidden");
    els.recruitmentContent.innerHTML = `
      <div class="recruit-cell"><h5>Verified Info</h5><ul>${renderListItems(rec.verifiedInfo, "None found")}</ul></div>
      <div class="recruit-cell"><h5>Missing Info</h5><ul>${renderListItems(rec.missingInfo, "Key details present")}</ul></div>
      <div class="recruit-cell"><h5>Suspicious Signals</h5><ul>${renderListItems(rec.suspiciousIndicators, "None")}</ul></div>
      <div class="recruit-cell"><h5>Strong Fraud Signals</h5><ul>${renderListItems(rec.strongFraudIndicators, "None")}</ul></div>
    `;
  } else {
    els.recruitmentBox.classList.add("hidden");
  }

  els.doList.innerHTML = renderListItems(exp.whatToDo);
  els.avoidList.innerHTML = renderListItems(exp.whatToAvoid);

  els.reportLinksList.innerHTML = (exp.whereToReport || [])
    .map((r) => `<div class="helpline-item"><a href="${escapeHtml(r.url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(r.contact)}</a> &mdash; ${escapeHtml(r.name)}</div>`)
    .join("");

  const cards = [];
  (data.urlFindings || []).forEach((u) => {
    cards.push(`
      <div class="subcard">
        <div class="label-between">
          <h4>Link: ${escapeHtml(u.hostname || u.url)}</h4>
          <span class="status-pill st-${escapeHtml(u.riskLevel)}">${escapeHtml(u.status.replace(/_/g, " "))}</span>
        </div>
        <ul class="bullet-list">${renderListItems(u.indicators)}</ul>
      </div>`);
  });

  (data.upiFindings || []).forEach((up) => {
    const pillCls = up.status === "HIGH_RISK" ? "HIGH_RISK" : "CAUTION";
    cards.push(`
      <div class="subcard">
        <div class="label-between">
          <h4>${escapeHtml(up.kind)}: ${escapeHtml(up.vpa || up.raw)}</h4>
          <span class="status-pill st-${pillCls}">${escapeHtml(up.status.replace(/_/g, " "))}</span>
        </div>
        <p class="body-sm">Recipient: ${escapeHtml(up.payeeName)}${up.amount ? ` &bull; Amount: ₹${up.amount.toLocaleString("en-IN")}` : ""}</p>
        <ul class="bullet-list">${renderListItems(up.indicators)}</ul>
      </div>`);
  });

  if (data.obfuscationFlags && data.obfuscationFlags.length > 0) {
    cards.push(`
      <div class="subcard">
        <h4>Text Disguise / Obfuscation</h4>
        <ul class="bullet-list">${data.obfuscationFlags.map((f) => `<li>${escapeHtml(f.explanation)}</li>`).join("")}</ul>
      </div>`);
  }

  if (data.mlInsights) {
    const ml = data.mlInsights;
    const defPct = Math.round(ml.defended.scamProbability * 100);
    const undefPct = Math.round(ml.undefended.scamProbability * 100);
    const feats = (ml.defended?.topFeatures || [])
      .map((f) => `${escapeHtml(f.feature)} (${f.contribution >= 0 ? "+" : ""}${f.contribution})`)
      .join(", ");
    cards.push(`
      <div class="subcard">
        <h4>Local ML Classifier Signals</h4>
        <div class="prob-bar-wrap">
          <div class="label-between"><span class="body-sm">Defended TF-IDF Logistic Regression</span><strong>${defPct}%</strong></div>
          <div class="prob-track"><div class="prob-fill ${defPct >= 50 ? "prob-fill-danger" : "prob-fill-safe"}" style="width:${defPct}%"></div></div>
        </div>
        <div class="prob-bar-wrap">
          <div class="label-between"><span class="body-sm">Undefended Naive Bayes Baseline</span><strong>${undefPct}%</strong></div>
          <div class="prob-track"><div class="prob-fill ${undefPct >= 50 ? "prob-fill-danger" : "prob-fill-safe"}" style="width:${undefPct}%"></div></div>
        </div>
        ${feats ? `<p class="panel-sub" style="margin-top:8px">Top learned features: ${feats}</p>` : ""}
      </div>`);
  }

  if (cards.length === 0) {
    cards.push(`<div class="subcard">No links, UPI IDs, or obfuscation tricks were found in this message.</div>`);
  }
  els.detailsContent.innerHTML = cards.join("");

  els.familyText.textContent = data.familySafetyMessage || "";
  els.incidentText.textContent = data.incidentSummary || "";
}

async function runMessageCheck() {
  showBoxError(els.messageError, "");
  const text = els.messageInput.value.trim();
  if (!text) {
    showBoxError(els.messageError, "Paste a message, interview invite, link, or UPI text first.");
    return;
  }

  els.checkBtn.disabled = true;
  els.checkBtn.textContent = "Analyzing...";
  try {
    const res = await fetch("/api/check", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        text,
        channel: els.channelSelect.value,
        sender: els.senderInput.value.trim(),
        context: {
          alreadyHappened: els.alreadyHappenedSelect.value,
          expecting: els.expectingSelect.value
        }
      })
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Check failed");
    renderMessageResult(data);
  } catch (err) {
    showBoxError(els.messageError, err.message);
  } finally {
    els.checkBtn.disabled = false;
    els.checkBtn.textContent = "Analyze Message";
  }
}

async function runLinkCheck(overrideUrl) {
  const url = String(overrideUrl || els.quickUrlInput.value).trim();
  if (!url) return;
  els.quickUrlInput.value = url;

  const res = await fetch("/api/check-url", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url })
  });
  const u = await res.json();
  const tierText = u.riskLevel === "HIGH_RISK" ? "RED: HIGH RISK" : u.riskLevel === "LOW_RISK" ? "GREEN: LOW RISK" : "YELLOW: CAUTION";

  els.quickUrlResult.innerHTML = `
    <div class="subcard">
      <div class="label-between">
        <h4>Website: ${escapeHtml(u.hostname || u.url)}</h4>
        <span class="status-pill st-${escapeHtml(u.riskLevel)}">${tierText}</span>
      </div>
      <p class="body-sm" style="margin:6px 0">Status: <strong>${escapeHtml(u.status.replace(/_/g, " "))}</strong>${u.impersonatedBrand ? ` &bull; Impersonating: <strong>${escapeHtml(u.impersonatedBrand)}</strong>` : ""}</p>
      <ul class="bullet-list">${renderListItems(u.indicators)}</ul>
    </div>`;
}

async function decodeImageElementWithQr(imgEl) {
  const canvas = document.createElement("canvas");
  canvas.width = imgEl.naturalWidth || imgEl.width;
  canvas.height = imgEl.naturalHeight || imgEl.height;
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  ctx.drawImage(imgEl, 0, 0, canvas.width, canvas.height);

  if (typeof window.jsQR === "function") {
    const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
    const decoded = window.jsQR(imageData.data, imageData.width, imageData.height);
    if (decoded?.data) return decoded.data;
  }

  if ("BarcodeDetector" in window) {
    const detector = new window.BarcodeDetector({ formats: ["qr_code"] });
    const codes = await detector.detect(canvas);
    if (codes.length > 0 && codes[0].rawValue) return codes[0].rawValue;
  }

  return null;
}

async function inspectDecodedQrPayload(payload) {
  const res = await fetch("/api/check-qr", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ payload })
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || "QR inspection failed");

  const tierText = data.riskLevel === "HIGH_RISK" ? "RED: HIGH RISK" : data.riskLevel === "LOW_RISK" ? "GREEN: LOW RISK" : "YELLOW: CAUTION";
  const upi = data.upiDetails;

  els.qrResultBox.innerHTML = `
    <div class="subcard">
      <div class="label-between">
        <h4>Payload Type: ${escapeHtml(data.payloadType.replace(/_/g, " "))}</h4>
        <span class="status-pill st-${escapeHtml(data.riskLevel)}">${tierText}</span>
      </div>
      <p class="body-sm" style="margin:6px 0">${escapeHtml(data.safetyNotice)}</p>
      <div style="margin:8px 0">
        <span class="field-caption">Decoded QR Content (Not Opened)</span>
        <pre class="code-text">${escapeHtml(data.rawPayload)}</pre>
      </div>
      ${upi ? `
      <div style="margin:8px 0">
        <span class="field-caption">Decoded UPI Payment Details</span>
        <p class="body-sm">
          <strong>UPI ID:</strong> ${escapeHtml(upi.vpa || "Missing")}<br/>
          <strong>Recipient:</strong> ${escapeHtml(upi.payeeName)}<br/>
          <strong>Amount:</strong> ${upi.amount !== null ? `₹${upi.amount.toLocaleString("en-IN")} ${escapeHtml(upi.currency)}` : "Not fixed"}<br/>
          <strong>Note:</strong> ${escapeHtml(upi.note || "None")}
        </p>
      </div>` : ""}
      <span class="field-caption">Warning Signs &amp; Explanation</span>
      <ul class="bullet-list">${renderListItems(data.warnings)}</ul>
      <p class="body-sm" style="margin-top:8px"><strong>Recommended Action:</strong> ${escapeHtml(data.recommendedAction)}</p>
    </div>`;
}

async function handleQrBlobOrFile(blobOrFile) {
  showBoxError(els.qrError, "");
  if (!blobOrFile) return;

  if (blobOrFile.size > 5 * 1024 * 1024) {
    showBoxError(els.qrError, "QR image exceeds 5 MB limit.");
    return;
  }
  if (!/^image\/(png|jpeg|webp)$/i.test(blobOrFile.type)) {
    showBoxError(els.qrError, "Please upload a valid PNG, JPG, or WebP image.");
    return;
  }

  const objectUrl = URL.createObjectURL(blobOrFile);
  try {
    const img = new Image();
    await new Promise((resolve, reject) => {
      img.onload = resolve;
      img.onerror = () => reject(new Error("Could not load image file."));
      img.src = objectUrl;
    });

    els.qrThumb.src = objectUrl;
    els.qrPreviewRow.classList.remove("hidden");

    const decodedText = await decodeImageElementWithQr(img);
    if (!decodedText) {
      els.qrResultBox.innerHTML = `<div class="alert-error">No readable QR code was found in this image. Try a clearer, uncropped QR photo.</div>`;
      return;
    }
    await inspectDecodedQrPayload(decodedText);
  } catch (err) {
    showBoxError(els.qrError, err.message);
  }
}

function copyText(text, btn) {
  navigator.clipboard?.writeText(text).then(() => {
    const prev = btn.textContent;
    btn.textContent = "Copied";
    setTimeout(() => (btn.textContent = prev), 1200);
  });
}

async function loadAmlBenchmark() {
  try {
    const attackType = els.amlAttackSelect.value;
    const res = await fetch(`/api/aml-metrics?attackType=${encodeURIComponent(attackType)}`);
    const data = await res.json();
    const b = data.benchmark;
    els.amlDatasetMeta.textContent = `Trained on ${b.dataset.totalTrainDocs} docs (${b.dataset.uciTrainCount} real UCI SMS + weighted Indian corpus) in ${b.dataset.trainDurationMs} ms • UCI Held-Out: ${b.dataset.uciTestCount} • Indian Held-Out: ${b.dataset.indianEvalCount}`;

    const rows = [
      { name: `UCI SMS Held-Out (${b.dataset.uciTestCount}) — Undefended Naive Bayes`, m: b.uciHeldOut.undefendedMl, hl: false },
      { name: `UCI SMS Held-Out (${b.dataset.uciTestCount}) — Defended TF-IDF Logistic Regression`, m: b.uciHeldOut.defendedMl, hl: true },
      { name: "Indian Held-Out Clean (25) — Undefended Naive Bayes", m: b.clean.undefendedMl, hl: false },
      { name: "Indian Held-Out Clean (25) — PausePay Defended Hybrid", m: b.clean.pausepayDefended, hl: true },
      { name: `Indian Under ${attackType} (25) — Undefended Naive Bayes`, m: b.underAttack.undefendedMl, hl: false },
      { name: `Indian Under ${attackType} (25) — PausePay Defended Hybrid`, m: b.underAttack.pausepayDefended, hl: true }
    ];

    els.amlMetricsBody.innerHTML = rows
      .map(
        (r) => `
      <tr class="${r.hl ? "row-highlight" : ""}">
        <td>${escapeHtml(r.name)}</td>
        <td>${r.m.tp}</td>
        <td>${r.m.fp}</td>
        <td>${r.m.tn}</td>
        <td>${r.m.fn}</td>
        <td>${r.m.precision.toFixed(3)}</td>
        <td>${r.m.recall.toFixed(3)}</td>
        <td>${r.m.f1.toFixed(3)}</td>
        <td>${r.m.fpr.toFixed(3)}</td>
        <td>${r.m.fnr.toFixed(3)}</td>
      </tr>`
      )
      .join("");
  } catch (err) {
    showBoxError(els.amlError, `Failed to load AML benchmark: ${err.message}`);
  }
}

async function runAmlAttackDemo() {
  showBoxError(els.amlError, "");
  const text = els.amlInputText.value.trim();
  if (!text) {
    showBoxError(els.amlError, "Enter a message to test adversarial evasion.");
    return;
  }

  try {
    const res = await fetch("/api/aml-attack", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text, attackType: els.amlAttackSelect.value })
    });
    const d = await res.json();
    if (!res.ok) throw new Error(d.error || "Attack simulation failed");

    els.amlAttackResult.classList.remove("hidden");
    els.amlAttackedText.textContent = d.attackedText;

    const uClean = d.beforeAttack.undefendedMl;
    const uAtt = d.underAttack.undefendedMl;
    const dAtt = d.underAttack.defendedMl;
    const uPct = Math.round(uAtt.scamProbability * 100);
    const dPct = Math.round(dAtt.scamProbability * 100);
    const topFeats = (dAtt.topFeatures || []).map((f) => `${escapeHtml(f.feature)} (${f.contribution})`).join(", ");

    els.amlCompareGrid.innerHTML = `
      <div class="subcard">
        <div class="label-between">
          <h4>Undefended Naive Bayes</h4>
          <span class="status-pill st-${uAtt.predictedLabel === 1 ? "HIGH_RISK" : "LOW_RISK"}">
            ${uAtt.predictedLabel === 1 ? "Caught" : "Fooled (Predicted Safe)"}
          </span>
        </div>
        <div class="prob-bar-wrap">
          <div class="label-between"><span class="body-sm">Before: ${Math.round(uClean.scamProbability * 100)}% &rarr; Under Attack:</span><strong>${uPct}%</strong></div>
          <div class="prob-track"><div class="prob-fill ${uPct >= 50 ? "prob-fill-danger" : "prob-fill-safe"}" style="width:${uPct}%"></div></div>
        </div>
        <p class="panel-sub" style="margin-top:8px">${uAtt.matchedVocabTokens}/${uAtt.totalInputTokens} raw tokens matched vocabulary</p>
      </div>
      <div class="subcard">
        <div class="label-between">
          <h4>PausePay Defended Pipeline</h4>
          <span class="status-pill st-${escapeHtml(d.underAttack.pausepayRiskLevel)}">${escapeHtml(d.underAttack.pausepayVerdict)}</span>
        </div>
        <div class="prob-bar-wrap">
          <div class="label-between"><span class="body-sm">Defended ML Score Under Attack:</span><strong>${dPct}%</strong></div>
          <div class="prob-track"><div class="prob-fill ${dPct >= 50 ? "prob-fill-danger" : "prob-fill-safe"}" style="width:${dPct}%"></div></div>
        </div>
        <p class="panel-sub" style="margin-top:8px">Obfuscations stripped: ${d.underAttack.obfuscationDetected.length} &bull; Top features: ${topFeats || "N/A"}</p>
      </div>`;

    await loadAmlBenchmark();
  } catch (err) {
    showBoxError(els.amlError, err.message);
  }
}

async function init() {
  try {
    const [scenRes, resRes] = await Promise.all([fetch("/api/scenarios"), fetch("/api/resources")]);
    const scenData = await scenRes.json();
    const resData = await resRes.json();
    state.scenarios = scenData.scenarios || [];

    els.allResourcesGrid.innerHTML = (resData.resources || [])
      .map((r) => `
        <div class="subcard">
          <h4>${escapeHtml(r.name)}</h4>
          <p class="body-sm">${escapeHtml(r.whenToUse)}</p>
          <p style="margin:8px 0 0"><a href="${escapeHtml(r.url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(r.contact)}</a></p>
        </div>`)
      .join("");
  } catch {
    showBoxError(els.messageError, "Could not load examples from local server.");
  }

  state.scenarios.forEach((sc) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "chip-btn";
    btn.textContent = sc.label;
    btn.addEventListener("click", () => {
      document.querySelectorAll("#scenarioButtons .chip-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      els.messageInput.value = sc.text;
      els.channelSelect.value = sc.channel;
      els.senderInput.value = sc.sender;
      showBoxError(els.messageError, "");
    });
    els.scenarioButtons.appendChild(btn);
  });

  document.querySelectorAll("[data-view]").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });
  document.querySelectorAll(".feature-card").forEach((card) => {
    card.addEventListener("click", () => switchView(card.dataset.jump, card.dataset.focus || null));
  });

  document.querySelectorAll(".subtab").forEach((tab) => {
    tab.addEventListener("click", () => {
      document.querySelectorAll(".subtab").forEach((t) => t.classList.remove("active"));
      document.querySelectorAll(".subpanel").forEach((p) => p.classList.remove("active"));
      tab.classList.add("active");
      document.getElementById(tab.dataset.tab).classList.add("active");
    });
  });

  const SpeechRec = window.SpeechRecognition || window.webkitSpeechRecognition;
  if (!SpeechRec) {
    els.dictateBtn.disabled = true;
    els.dictateBtn.title = "Voice dictation not supported in this browser";
  } else {
    els.dictateBtn.addEventListener("click", () => {
      if (state.isDictating && state.recognition) {
        state.recognition.stop();
        return;
      }
      const rec = new SpeechRec();
      rec.continuous = true;
      rec.lang = "en-IN";
      rec.onresult = (e) => {
        for (let i = e.resultIndex; i < e.results.length; i++) {
          if (e.results[i].isFinal) {
            els.messageInput.value = `${els.messageInput.value} ${e.results[i][0].transcript}`.trim();
          }
        }
      };
      rec.onend = () => {
        state.isDictating = false;
        els.dictateBtn.textContent = "Speak / Dictate";
        els.dictateBtn.classList.remove("recording");
      };
      state.recognition = rec;
      state.isDictating = true;
      els.dictateBtn.textContent = "Stop";
      els.dictateBtn.classList.add("recording");
      rec.start();
    });
  }

  els.checkBtn.addEventListener("click", runMessageCheck);
  els.clearBtn.addEventListener("click", () => {
    els.messageInput.value = "";
    els.senderInput.value = "";
    showBoxError(els.messageError, "");
  });

  els.quickUrlBtn.addEventListener("click", () => runLinkCheck());
  document.querySelectorAll(".preset-url").forEach((b) => {
    b.addEventListener("click", () => runLinkCheck(b.dataset.url));
  });

  els.qrBrowseBtn.addEventListener("click", () => els.qrFileInput.click());
  els.qrFileInput.addEventListener("change", (e) => handleQrBlobOrFile(e.target.files?.[0]));
  els.qrDropzone.addEventListener("dragover", (e) => { e.preventDefault(); els.qrDropzone.classList.add("dragover"); });
  els.qrDropzone.addEventListener("dragleave", () => els.qrDropzone.classList.remove("dragover"));
  els.qrDropzone.addEventListener("drop", (e) => {
    e.preventDefault();
    els.qrDropzone.classList.remove("dragover");
    handleQrBlobOrFile(e.dataTransfer.files?.[0]);
  });

  document.querySelectorAll(".sample-qr-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        const res = await fetch(`/api/sample-qr?type=${encodeURIComponent(btn.dataset.sample)}`);
        if (!res.ok) throw new Error("Failed to fetch sample QR image.");
        const blob = await res.blob();
        await handleQrBlobOrFile(blob);
      } catch (err) {
        showBoxError(els.qrError, err.message);
      }
    });
  });

  document.getElementById("copyAskBackBtn").addEventListener("click", (e) => {
    if (state.lastResult) copyText(state.lastResult.askBackQuestion, e.target);
  });
  document.getElementById("copyFamilyBtn").addEventListener("click", (e) => {
    if (state.lastResult) copyText(state.lastResult.familySafetyMessage, e.target);
  });
  document.getElementById("copyIncidentBtn").addEventListener("click", (e) => {
    if (state.lastResult) copyText(state.lastResult.incidentSummary, e.target);
  });
  document.getElementById("downloadIncidentBtn").addEventListener("click", () => {
    if (!state.lastResult) return;
    const blob = new Blob([state.lastResult.incidentSummary], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "pausepay-incident-summary.txt";
    a.click();
    URL.revokeObjectURL(url);
  });

  els.runAmlAttackBtn.addEventListener("click", runAmlAttackDemo);
  els.refreshAmlMetricsBtn.addEventListener("click", loadAmlBenchmark);
  els.amlAttackSelect.addEventListener("change", loadAmlBenchmark);
}

init();
