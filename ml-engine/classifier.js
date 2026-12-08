// Real local Machine Learning models trained at startup on the combined
// UCI SMS Spam Collection (5,574 real messages) + Indian fraud corpus:
// 1. Undefended Naive Bayes (raw tokens, no adversarial normalization)
// 2. Adversarial-Defended TF-IDF Logistic Regression (Word + Bigram + Char-4-Gram)

import { loadDatasets, INDIAN_TRAIN_DATA } from "./dataset.js";
import { normalizeAndInspectText } from "../analyzers/textNormalizer.js";
import { NEGATION_AND_SAFE_PATTERNS } from "../detectors/categories.js";
import { generateAdversarialAttack } from "./adversarialAttacks.js";

const DATASETS = loadDatasets();

function sigmoid(z) {
  if (z > 30) return 1;
  if (z < -30) return 0;
  return 1 / (1 + Math.exp(-z));
}

function naiveTokenize(rawText) {
  return String(rawText || "")
    .toLowerCase()
    .split(/[\s,!?():;"']+/)
    .map((t) => t.replace(/^[./-]+|[./-]+$/g, ""))
    .filter((t) => t.length >= 2);
}

function defendedFeatures(rawText) {
  const { normalized } = normalizeAndInspectText(rawText);
  let cleaned = normalized.toLowerCase();
  for (const rx of NEGATION_AND_SAFE_PATTERNS) {
    cleaned = cleaned.replace(rx, " ");
  }

  const words = cleaned
    .replace(/[^a-z0-9@./\s-]/g, " ")
    .split(/\s+/)
    .filter((w) => w.length >= 2);

  const feats = new Map();
  const add = (key, val = 1) => feats.set(key, (feats.get(key) || 0) + val);

  for (let i = 0; i < words.length; i++) {
    const w = words[i];
    add(`w:${w}`, 1.2);
    if (i + 1 < words.length) {
      add(`bg:${w}_${words[i + 1]}`, 1.4);
    }
    if (w.length >= 4 && w.length <= 24) {
      for (let j = 0; j <= w.length - 4; j++) {
        add(`c4:${w.slice(j, j + 4)}`, 0.35);
      }
    }
  }
  return feats;
}

class UndefendedNaiveBayes {
  constructor() {
    this.scamCounts = new Map();
    this.safeCounts = new Map();
    this.totalScamTokens = 0;
    this.totalSafeTokens = 0;
    this.vocab = new Set();
    this.scamDocs = 0;
    this.safeDocs = 0;
  }

  fit(samples) {
    for (const { label, text } of samples) {
      const tokens = naiveTokenize(text);
      if (label === 1) {
        this.scamDocs++;
        for (const t of tokens) {
          this.vocab.add(t);
          this.scamCounts.set(t, (this.scamCounts.get(t) || 0) + 1);
          this.totalScamTokens++;
        }
      } else {
        this.safeDocs++;
        for (const t of tokens) {
          this.vocab.add(t);
          this.safeCounts.set(t, (this.safeCounts.get(t) || 0) + 1);
          this.totalSafeTokens++;
        }
      }
    }
  }

  predict(rawText) {
    const tokens = naiveTokenize(rawText);
    const vSize = Math.max(1, this.vocab.size);
    let logScam = Math.log((this.scamDocs + 1) / (this.scamDocs + this.safeDocs + 2));
    let logSafe = Math.log((this.safeDocs + 1) / (this.scamDocs + this.safeDocs + 2));

    let matchedVocabTokens = 0;
    for (const t of tokens) {
      if (!this.vocab.has(t)) continue;
      matchedVocabTokens++;
      const pScam = ((this.scamCounts.get(t) || 0) + 1) / (this.totalScamTokens + vSize);
      const pSafe = ((this.safeCounts.get(t) || 0) + 1) / (this.totalSafeTokens + vSize);
      logScam += Math.log(pScam);
      logSafe += Math.log(pSafe);
    }

    const scamProbability = sigmoid(logScam - logSafe);
    return {
      model: "Undefended Naive Bayes",
      scamProbability: Number(scamProbability.toFixed(4)),
      predictedLabel: scamProbability >= 0.5 ? 1 : 0,
      matchedVocabTokens,
      totalInputTokens: tokens.length
    };
  }
}

class DefendedLogisticRegression {
  constructor() {
    this.weights = new Map();
    this.idf = new Map();
    this.bias = 0;
  }

  fit(samples, epochs = 18, lr = 0.4, l2 = 0.0008) {
    const docFreq = new Map();
    const docMaps = samples.map((s) => {
      const m = defendedFeatures(s.text);
      for (const k of m.keys()) {
        docFreq.set(k, (docFreq.get(k) || 0) + 1);
      }
      return { label: s.label, map: m };
    });

    // Prune ultra-rare features (df < 2) to keep model fast and prevent overfitting
    const nDocs = samples.length;
    for (const [k, df] of docFreq.entries()) {
      if (df >= 2) {
        this.idf.set(k, Math.log((nDocs + 1) / (df + 1)) + 1);
      }
    }

    const vectors = docMaps.map(({ label, map }) => ({
      label,
      vec: this.#toNormalizedTfIdf(map)
    }));

    for (let ep = 0; ep < epochs; ep++) {
      for (const { label, vec } of vectors) {
        let z = this.bias;
        for (const [k, val] of vec.entries()) {
          z += (this.weights.get(k) || 0) * val;
        }
        const pred = sigmoid(z);
        const err = pred - label;

        this.bias -= lr * err;
        for (const [k, val] of vec.entries()) {
          const w = this.weights.get(k) || 0;
          this.weights.set(k, w - lr * (err * val + l2 * w));
        }
      }
    }
  }

  #toNormalizedTfIdf(featMap) {
    const vec = new Map();
    let normSq = 0;
    for (const [k, tf] of featMap.entries()) {
      const idf = this.idf.get(k);
      if (!idf) continue;
      const w = (1 + Math.log(tf)) * idf;
      vec.set(k, w);
      normSq += w * w;
    }
    const norm = Math.sqrt(normSq) || 1;
    for (const [k, w] of vec.entries()) {
      vec.set(k, w / norm);
    }
    return vec;
  }

  predict(rawText) {
    const featMap = defendedFeatures(rawText);
    const vec = this.#toNormalizedTfIdf(featMap);

    let z = this.bias;
    const contributions = [];

    for (const [k, val] of vec.entries()) {
      const w = this.weights.get(k) || 0;
      const contrib = w * val;
      z += contrib;
      if (k.startsWith("w:") || k.startsWith("bg:")) {
        contributions.push({
          feature: k.replace(/^(?:w|bg):/, "").replace("_", " "),
          contribution: Number(contrib.toFixed(4))
        });
      }
    }

    contributions.sort((a, b) => Math.abs(b.contribution) - Math.abs(a.contribution));
    const scamProbability = sigmoid(z);

    return {
      model: "Adversarial-Normalized TF-IDF Logistic Regression",
      scamProbability: Number(scamProbability.toFixed(4)),
      predictedLabel: scamProbability >= 0.5 ? 1 : 0,
      topFeatures: contributions.slice(0, 6)
    };
  }
}

const trainStart = Date.now();
const undefendedModel = new UndefendedNaiveBayes();
undefendedModel.fit(DATASETS.TRAIN_DATA);

// Adversarial Training: augment DefendedLogisticRegression with perturbed scam examples
// so benign padding & obfuscation evasion do not suppress scam features.
const adversarialAugmentedTrain = [
  ...DATASETS.TRAIN_DATA,
  ...INDIAN_TRAIN_DATA.filter((d) => d.label === 1).map((d) => ({
    label: 1,
    text: generateAdversarialAttack(d.text, "BENIGN_PADDING")
  }))
];

const defendedModel = new DefendedLogisticRegression();
defendedModel.fit(adversarialAugmentedTrain);
const trainDurationMs = Date.now() - trainStart;

export function classifyWithModels(rawText) {
  return {
    undefended: undefendedModel.predict(rawText),
    defended: defendedModel.predict(rawText)
  };
}

export function getTrainingSummary() {
  return {
    uciSource: DATASETS.uciSource,
    uciTotal: DATASETS.uciTotal,
    uciTrainCount: DATASETS.uciTrainCount,
    uciTestCount: DATASETS.uciTestCount,
    indianTrainCount: DATASETS.indianTrainCount,
    indianEvalCount: DATASETS.indianEvalCount,
    totalTrainDocs: DATASETS.TRAIN_DATA.length,
    undefendedVocabSize: undefendedModel.vocab.size,
    defendedFeatureCount: defendedModel.idf.size,
    trainDurationMs
  };
}

export function getEvaluationSets() {
  return {
    uciTest: DATASETS.UCI_TEST_DATA,
    indianEval: DATASETS.INDIAN_EVAL_DATA
  };
}
