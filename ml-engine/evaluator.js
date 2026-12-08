// Evaluates Undefended Naive Bayes vs. PausePay Defended Pipeline on:
// 1. Real UCI SMS Spam held-out test split (~1,115 unseen messages)
// 2. Indian scam & walk-in fraud held-out set (Clean vs. Adversarially Attacked)

import { classifyWithModels, getTrainingSummary, getEvaluationSets } from "./classifier.js";
import { generateAdversarialAttack } from "./adversarialAttacks.js";

function computeCounts(predictions, labels) {
  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;

  for (let i = 0; i < labels.length; i++) {
    const actual = labels[i] === 1;
    const pred = predictions[i] === 1;
    if (actual && pred) tp++;
    else if (!actual && pred) fp++;
    else if (!actual && !pred) tn++;
    else fn++;
  }

  const precision = tp / (tp + fp || 1);
  const recall = tp / (tp + fn || 1);
  const f1 = (2 * precision * recall) / (precision + recall || 1);
  const fpr = fp / (fp + tn || 1);
  const fnr = fn / (fn + tp || 1);

  return {
    total: labels.length,
    tp,
    fp,
    tn,
    fn,
    precision: Number(precision.toFixed(3)),
    recall: Number(recall.toFixed(3)),
    f1: Number(f1.toFixed(3)),
    fpr: Number(fpr.toFixed(3)),
    fnr: Number(fnr.toFixed(3))
  };
}

export function runAmlBenchmark(assessMessageRiskFn, attackType = "COMBINED_EVASION") {
  const { uciTest, indianEval } = getEvaluationSets();
  const indianLabels = indianEval.map((d) => d.label);

  const undefCleanPreds = [];
  const defCleanPreds = [];
  const undefAttackPreds = [];
  const defAttackPreds = [];

  for (const item of indianEval) {
    const cleanMl = classifyWithModels(item.text);
    const cleanHybrid = assessMessageRiskFn({ text: item.text });
    undefCleanPreds.push(cleanMl.undefended.predictedLabel);
    defCleanPreds.push(cleanHybrid.riskLevel !== "LOW_RISK" ? 1 : 0);

    const testText = item.label === 1 ? generateAdversarialAttack(item.text, attackType) : item.text;
    const attackMl = classifyWithModels(testText);
    const attackHybrid = assessMessageRiskFn({ text: testText });
    undefAttackPreds.push(attackMl.undefended.predictedLabel);
    defAttackPreds.push(attackHybrid.riskLevel !== "LOW_RISK" ? 1 : 0);
  }

  // Real UCI SMS Spam 20% held-out benchmark (~1,115 unseen real SMS messages)
  const uciLabels = uciTest.map((d) => d.label);
  const uciDefendedMlPreds = [];
  const uciUndefendedMlPreds = [];
  for (const item of uciTest) {
    const ml = classifyWithModels(item.text);
    uciUndefendedMlPreds.push(ml.undefended.predictedLabel);
    uciDefendedMlPreds.push(ml.defended.predictedLabel);
  }

  return {
    dataset: {
      ...getTrainingSummary(),
      attackType
    },
    uciHeldOut: {
      undefendedMl: computeCounts(uciUndefendedMlPreds, uciLabels),
      defendedMl: computeCounts(uciDefendedMlPreds, uciLabels)
    },
    clean: {
      undefendedMl: computeCounts(undefCleanPreds, indianLabels),
      pausepayDefended: computeCounts(defCleanPreds, indianLabels)
    },
    underAttack: {
      undefendedMl: computeCounts(undefAttackPreds, indianLabels),
      pausepayDefended: computeCounts(defAttackPreds, indianLabels)
    }
  };
}
