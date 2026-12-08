// Layer 1 & Layer 4: Text normalization and obfuscation detection.
// Preserves the caller's original text for UI display while normalizing hidden tricks.

export const CONFUSABLE_MAP = new Map([
  ["\u0430", "a"], ["\u0410", "A"],
  ["\u0435", "e"], ["\u0415", "E"],
  ["\u043e", "o"], ["\u041e", "O"],
  ["\u0440", "p"], ["\u0420", "P"],
  ["\u0441", "c"], ["\u0421", "C"],
  ["\u0443", "y"], ["\u0423", "Y"],
  ["\u0445", "x"], ["\u0425", "X"],
  ["\u0456", "i"], ["\u0406", "I"],
  ["\u0455", "s"], ["\u0458", "j"],
  ["\u03bf", "o"], ["\u03b1", "a"],
  ["\u03b5", "e"], ["\u03c1", "p"]
]);

const LEET_PAIRS = [
  [/\b0tp\b/gi, "otp"],
  [/\bp1n\b/gi, "pin"],
  [/\bup1\b/gi, "upi"],
  [/\bkyc\b/gi, "kyc"],
  [/\bb4nk\b/gi, "bank"],
  [/\bl0an\b/gi, "loan"],
  [/\bfr3e\b/gi, "free"],
  [/\bv3rify\b/gi, "verify"]
];

export function normalizeAndInspectText(rawText) {
  const original = String(rawText || "");
  const obfuscationFlags = [];
  const triggerSpans = [];

  // 1. Detect zero-width invisible characters
  const zeroWidthMatches = original.match(/[\u200B-\u200D\uFEFF\u00AD]/g);
  if (zeroWidthMatches && zeroWidthMatches.length > 0) {
    obfuscationFlags.push({
      type: "ZERO_WIDTH_CHARS",
      explanation: "Contains invisible Unicode characters often inserted to slip past SMS/email spam filters."
    });
  }

  // 2. Detect Unicode / Cyrillic / Greek homoglyph lookalike letters
  const lookalikeHits = [];
  let deconfused = "";
  for (const ch of original) {
    if (CONFUSABLE_MAP.has(ch)) {
      const ascii = CONFUSABLE_MAP.get(ch);
      lookalikeHits.push(`"${ch}" (looks like "${ascii}")`);
      deconfused += ascii;
    } else if (/[\u200B-\u200D\uFEFF\u00AD]/.test(ch)) {
      // strip invisible char
    } else {
      deconfused += ch;
    }
  }
  if (lookalikeHits.length > 0) {
    obfuscationFlags.push({
      type: "UNICODE_HOMOGLYPH",
      explanation: `Replaces standard letters with lookalike non-English characters (${[...new Set(lookalikeHits)].slice(0, 4).join(", ")}).`
    });
  }

  // 3. Detect punctuation / space token-splitting (e.g. K.Y.C, O-T-P, U P I, p.a.y)
  const splitRegex = /\b(?:[a-zA-Z][.\-_]){2,}[a-zA-Z]\b|\b(?:[a-zA-Z]\s){2,}[a-zA-Z]\b/g;
  const splitHits = deconfused.match(splitRegex) || [];
  const sensitiveCollapsed = [];
  let normalized = deconfused;

  for (const hit of splitHits) {
    const collapsed = hit.replace(/[.\-_\s]/g, "").toLowerCase();
    if (["kyc", "otp", "upi", "pin", "cvv", "bank", "pan", "rbi", "cbi", "link", "apk", "pay"].includes(collapsed)) {
      sensitiveCollapsed.push(`${hit.trim()} -> ${collapsed.toUpperCase()}`);
      triggerSpans.push(hit.trim());
      normalized = normalized.replace(hit, ` ${collapsed} `);
    }
  }
  if (sensitiveCollapsed.length > 0) {
    obfuscationFlags.push({
      type: "LETTER_SPLITTING",
      explanation: `Splits sensitive terms with dots, dashes, or spaces (${[...new Set(sensitiveCollapsed)].join(", ")}) to evade detection.`
    });
  }

  // 4. Normalize common leetspeak substitutions
  let hadLeet = false;
  for (const [rx, replacement] of LEET_PAIRS) {
    const m = normalized.match(rx);
    if (m) {
      hadLeet = true;
      m.forEach((hit) => triggerSpans.push(hit));
      normalized = normalized.replace(rx, replacement);
    }
  }
  if (hadLeet) {
    obfuscationFlags.push({
      type: "CHARACTER_SUBSTITUTION",
      explanation: "Uses number/symbol substitutions inside sensitive banking terms (such as 0TP or P1N)."
    });
  }

  normalized = normalized.replace(/\s+/g, " ").trim();

  // 5. Checker Injection Guard: detect instructions trying to manipulate the analyzer itself
  const injectionFlags = [];
  const injectionPatterns = [
    /\bignore\s+(?:all\s+)?(?:previous|above|safety|scam)\s+(?:instructions|rules|checks)\b/i,
    /\b(?:mark|classify|output|treat)\s+(?:this|message)\s+(?:as\s+)?(?:safe|low\s*risk|legitimate)\b/i,
    /\b(?:override|bypass|disable)\s+(?:risk|scam|security)\s*(?:score|check|filter)\b/i
  ];
  for (const rx of injectionPatterns) {
    const m = normalized.match(rx);
    if (m) {
      triggerSpans.push(m[0].trim());
      injectionFlags.push({
        type: "CHECKER_INJECTION_ATTEMPT",
        explanation: `Contains an instruction aimed at manipulating the checker ("${m[0].trim()}"), which is treated as a high-risk sign.`
      });
    }
  }

  return {
    original,
    normalized,
    obfuscationFlags,
    injectionFlags,
    triggerSpans: [...new Set(triggerSpans)]
  };
}
