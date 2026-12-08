// Inspects URLs and domains for spoofing, Punycode, lookalikes, unusual ports,
// suspicious subdomains, redirect query tricks, and .apk/executable downloads.
// Never claims unfamiliar external domains are guaranteed safe or automatically malicious.

import { CONFUSABLE_MAP } from "../analyzers/textNormalizer.js";

const OFFICIAL_BRANDS = [
  { brand: "SBI", domains: ["sbi.co.in", "onlinesbi.sbi", "bank.sbi"] },
  { brand: "HDFC Bank", domains: ["hdfcbank.com"] },
  { brand: "ICICI Bank", domains: ["icicibank.com"] },
  { brand: "Axis Bank", domains: ["axisbank.com"] },
  { brand: "Kotak Bank", domains: ["kotak.com"] },
  { brand: "Paytm", domains: ["paytm.com"] },
  { brand: "PhonePe", domains: ["phonepe.com"] },
  { brand: "Google Pay", domains: ["pay.google.com"] },
  { brand: "UIDAI / Aadhaar", domains: ["uidai.gov.in", "myaadhaar.uidai.gov.in"] },
  { brand: "Income Tax India", domains: ["incometax.gov.in"] },
  { brand: "India Post", domains: ["indiapost.gov.in"] },
  { brand: "EPFO", domains: ["epfindia.gov.in"] },
  { brand: "Parivahan", domains: ["parivahan.gov.in"] },
  { brand: "RBI", domains: ["rbi.org.in"] },
  { brand: "NPCI", domains: ["npci.org.in"] },
  { brand: "Amazon", domains: ["amazon.in", "amazon.com"] },
  { brand: "Flipkart", domains: ["flipkart.com"] }
];

const RISKY_TLDS = new Set([
  "xyz", "top", "click", "loan", "win", "vip", "club", "icu",
  "buzz", "work", "support", "tk", "ml", "ga", "cf", "gq", "shop", "online", "site"
]);

const SHORTENERS = new Set([
  "bit.ly", "tinyurl.com", "t.co", "cutt.ly", "rb.gy", "is.gd", "shorturl.at", "ow.ly", "tiny.cc"
]);

const REDIRECT_PARAM_NAMES = new Set(["redirect", "redirect_uri", "next", "url", "target", "dest", "continue", "goto", "return"]);

function editDistance(a, b) {
  const dp = Array.from({ length: a.length + 1 }, () => new Array(b.length + 1).fill(0));
  for (let i = 0; i <= a.length; i++) dp[i][0] = i;
  for (let j = 0; j <= b.length; j++) dp[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[a.length][b.length];
}

export function extractUrls(text) {
  const raw = String(text || "");
  const fullLinks = (raw.match(/(?:https?:\/\/|www\.)[^\s<>"')\]]+/gi) || [])
    .map((u) => u.replace(/[.,;!?]+$/, ""));
  const bareLinks = (raw.match(/\b[a-z0-9\u0400-\u04ff-]+\.(?:xyz|top|click|apk|tk|ml|in|com|co\.in|org|net)(?:\/[^\s<>"')\]]*)?/gi) || [])
    .map((u) => u.replace(/[.,;!?]+$/, ""))
    .filter((bare) => !fullLinks.some((full) => full.toLowerCase().includes(bare.toLowerCase())));

  return [...new Set([...fullLinks, ...bareLinks])];
}

export function inspectUrl(rawUrl) {
  const input = String(rawUrl || "").trim();
  const withScheme = /^[a-z]+:\/\//i.test(input) ? input : `https://${input}`;
  const indicators = [];
  let severityPoints = 0;
  let hostname = "";
  let pathname = "";
  let port = "";

  // Inspect raw host before URL() turns non-ASCII homoglyphs into Punycode
  const rawHostMatch = withScheme.match(/^[a-z]+:\/\/(?:[^@/?#]+@)?([^/?#:]+)/i);
  const rawHost = (rawHostMatch ? rawHostMatch[1] : "").toLowerCase();

  let cleanedHost = "";
  let hasHomoglyph = false;
  for (const ch of rawHost) {
    if (CONFUSABLE_MAP.has(ch)) {
      hasHomoglyph = true;
      cleanedHost += CONFUSABLE_MAP.get(ch);
    } else {
      cleanedHost += ch;
    }
  }

  let parsed = null;
  try {
    parsed = new URL(withScheme);
    hostname = parsed.hostname.toLowerCase();
    pathname = parsed.pathname || "/";
    port = parsed.port || "";

    if (parsed.username || input.includes("@")) {
      indicators.push("Contains '@' inside the URL, a trick used to hide the real destination website.");
      severityPoints += 35;
    }
    if (parsed.protocol === "http:" && input.toLowerCase().startsWith("http://")) {
      indicators.push("Uses unencrypted HTTP instead of HTTPS.");
      severityPoints += 15;
    }
    if (port && port !== "80" && port !== "443") {
      indicators.push(`Uses an unusual network port (:${port}) rarely seen on legitimate consumer websites.`);
      severityPoints += 25;
    }

    // Redirect query parameter check
    for (const [k, v] of parsed.searchParams.entries()) {
      if (REDIRECT_PARAM_NAMES.has(k.toLowerCase()) && /https?:\/\//i.test(v)) {
        indicators.push(`Contains a redirect query parameter ("${k}") pointing to another URL (${v.slice(0, 60)}).`);
        severityPoints += 25;
        break;
      }
    }
  } catch {
    indicators.push("Link structure looks malformed or disguised.");
    severityPoints += 30;
  }

  if (hasHomoglyph || hostname.startsWith("xn--") || hostname.includes(".xn--")) {
    indicators.push("Uses Punycode or lookalike non-English characters to mimic a familiar domain.");
    severityPoints += 55;
  }

  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname)) {
    indicators.push("Uses a raw IP address instead of a registered domain name.");
    severityPoints += 45;
  }

  const hostParts = hostname.split(".").filter(Boolean);
  const tld = hostParts[hostParts.length - 1] || "";
  if (RISKY_TLDS.has(tld)) {
    indicators.push(`Uses a ".${tld}" domain ending frequently abused by short-lived scam sites.`);
    severityPoints += 25;
  }

  if (hostParts.length >= 4 && !hostname.endsWith(".co.in") && !hostname.endsWith(".gov.in") && !hostname.endsWith(".org.in")) {
    indicators.push("Has an unusually deep subdomain chain (often used to place a trusted brand name at the front of a fake URL).");
    severityPoints += 20;
  }

  if (SHORTENERS.has(hostname)) {
    indicators.push("Uses a URL shortener that conceals the true destination until opened.");
    severityPoints += 25;
  }

  if (/\.(apk|exe|bat|scr|msi|zip)(\?|$)/i.test(pathname) || /download.*\.apk/i.test(input)) {
    indicators.push("Points directly to an Android .apk or executable download — installing apps from links risks OTP theft.");
    severityPoints += 65;
  }

  // Lookalike / official brand matching
  const hostToCheck = (cleanedHost || hostname).replace(/^www\./, "");
  let brandMatch = null;
  let isKnownOfficial = false;

  for (const entry of OFFICIAL_BRANDS) {
    const exact = entry.domains.some((d) => hostToCheck === d || hostToCheck.endsWith(`.${d}`));
    if (exact && !hasHomoglyph) {
      isKnownOfficial = true;
      brandMatch = entry.brand;
      break;
    }

    const brandSlug = entry.brand.toLowerCase().replace(/[^a-z0-9]/g, "");
    const shortBrand = entry.domains[0].split(".")[0];
    const sld = hostParts.length >= 2 ? hostParts[hostParts.length - 2] : hostToCheck;
    const containsBrand = hostToCheck.includes(shortBrand) || hostToCheck.includes(brandSlug);
    const closeSpelling = sld.length >= 4 && editDistance(sld.replace(/[^a-z0-9]/g, ""), shortBrand) <= 1;

    if (containsBrand || closeSpelling) {
      brandMatch = entry.brand;
      indicators.push(`Looks like an impersonation of ${entry.brand} (official website: ${entry.domains.join(" or ")}).`);
      severityPoints += 50;
      break;
    }
  }

  let status = "UNVERIFIED_EXTERNAL";
  let riskLevel = "CAUTION";

  if (isKnownOfficial && severityPoints < 20) {
    status = "KNOWN_OFFICIAL_DOMAIN";
    riskLevel = "LOW_RISK";
  } else if (severityPoints >= 45 || (brandMatch && !isKnownOfficial)) {
    status = brandMatch && !isKnownOfficial ? "FAKE_LOOKALIKE" : "HIGH_RISK_LINK";
    riskLevel = "HIGH_RISK";
  } else if (severityPoints >= 20) {
    status = "SUSPICIOUS_INDICATORS";
    riskLevel = "CAUTION";
  } else {
    status = "UNVERIFIED_EXTERNAL";
    riskLevel = "CAUTION";
    indicators.push("Domain is not on the known official list. Passing basic syntax checks does not prove a site is safe — verify the sender before signing in.");
  }

  return {
    url: input,
    hostname: hostname || rawHost,
    status,
    riskLevel,
    severityPoints: Math.min(100, severityPoints),
    impersonatedBrand: brandMatch && !isKnownOfficial ? brandMatch : null,
    officialBrand: isKnownOfficial ? brandMatch : null,
    indicators
  };
}
