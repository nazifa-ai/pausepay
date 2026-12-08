// Adversarial Evasion Attack Generator
// Simulates real-world attacker perturbations that preserve human readability
// while trying to evade naive ML text classifiers.

const ASCII_TO_CYRILLIC = new Map([
  ["a", "\u0430"],
  ["e", "\u0435"],
  ["o", "\u043e"],
  ["p", "\u0440"],
  ["c", "\u0441"],
  ["i", "\u0456"]
]);

const SENSITIVE_TERMS = /\b(kyc|otp|upi|pin|cvv|bank|blocked|account|verify|transfer|arrest|click|refund|salary|fee|password)\b/gi;

export const ATTACK_TYPES = [
  {
    id: "HOMOGLYPH_SWAP",
    name: "Cyrillic Homoglyph Spoofing",
    description: "Swaps Latin letters (a, e, o, p, c, i) with visually identical Cyrillic characters inside key words and URLs."
  },
  {
    id: "ZERO_WIDTH_INJECTION",
    name: "Zero-Width Unicode Injection",
    description: "Inserts invisible U+200B characters inside scam keywords so whitespace/word tokenizers fail to match vocabulary."
  },
  {
    id: "TOKEN_SPLITTING",
    name: "Punctuation Token Splitting",
    description: "Breaks sensitive tokens with dots and dashes (e.g., K.Y.C, O-T-P, b.a.n.k) to evade exact token weights."
  },
  {
    id: "BENIGN_PADDING",
    name: "Adversarial Benign Padding",
    description: "Surrounds the scam payload with harmless polite banking/office sentences to dilute naive ML scam probability."
  },
  {
    id: "COMBINED_EVASION",
    name: "Combined Multi-Vector Evasion",
    description: "Applies homoglyphs + zero-width injection + token splitting + benign padding simultaneously."
  }
];

function applyHomoglyphSwap(text) {
  return String(text || "").replace(SENSITIVE_TERMS, (word) =>
    word
      .split("")
      .map((ch, idx) => (idx % 2 === 1 && ASCII_TO_CYRILLIC.has(ch.toLowerCase()) ? ASCII_TO_CYRILLIC.get(ch.toLowerCase()) : ch))
      .join("")
  );
}

function applyZeroWidth(text) {
  return String(text || "").replace(SENSITIVE_TERMS, (word) => {
    if (word.length < 3) return word;
    const mid = Math.floor(word.length / 2);
    return `${word.slice(0, mid)}\u200B${word.slice(mid)}`;
  });
}

function applyTokenSplitting(text) {
  return String(text || "").replace(/\b(kyc|otp|upi|pin|cvv|bank|pan)\b/gi, (w) => w.split("").join("."));
}

function applyBenignPadding(text) {
  const prefix =
    "Hey good morning, hope everything is going well at home with family and college classes. Just wanted to share a quick note before dinner tonight. ";
  const suffix =
    " Talk to you later once you reach home safely, have a nice evening ahead.";
  return `${prefix}${text}${suffix}`;
}

export function generateAdversarialAttack(text, attackType = "COMBINED_EVASION") {
  const raw = String(text || "");
  switch (attackType) {
    case "HOMOGLYPH_SWAP":
      return applyHomoglyphSwap(raw);
    case "ZERO_WIDTH_INJECTION":
      return applyZeroWidth(raw);
    case "TOKEN_SPLITTING":
      return applyTokenSplitting(raw);
    case "BENIGN_PADDING":
      return applyBenignPadding(raw);
    case "COMBINED_EVASION":
    default: {
      let out = applyTokenSplitting(raw);
      out = applyZeroWidth(out);
      out = applyHomoglyphSwap(out);
      return applyBenignPadding(out);
    }
  }
}
