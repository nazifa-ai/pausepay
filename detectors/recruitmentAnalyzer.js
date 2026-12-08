// Recruitment & Walk-In Interview Fraud Analyzer.
// Distinguishes Verified Info, Missing Info, Suspicious Indicators, and Strong Fraud Indicators
// without accusing an employer based on a single isolated item.

const FREE_EMAIL_DOMAINS = new Set([
  "gmail.com", "yahoo.com", "yahoo.co.in", "outlook.com", "hotmail.com", "rediffmail.com", "proton.me"
]);

const RECRUITMENT_CONTEXT_REGEX = /\b(interview|job\s*offer|internship|hr\b|hr\s|walk[-\s]?in|joining|salary|stipend|vacancy|hiring|selected|offer\s*letter|candidate|designation|work\s*from\s*home|data\s*entry|captcha)\b/i;

export function analyzeRecruitment(text, sender = "") {
  const raw = String(text || "");
  if (!RECRUITMENT_CONTEXT_REGEX.test(raw)) {
    return { isRecruitment: false };
  }

  const verifiedInfo = [];
  const missingInfo = [];
  const suspiciousIndicators = [];
  const strongFraudIndicators = [];
  const triggerPhrases = [];

  // 1. Check emails & official websites
  const emails = raw.match(/\b[a-z0-9._%+-]+@([a-z0-9.-]+\.[a-z]{2,})\b/gi) || [];
  const corporateEmails = [];
  const freeEmails = [];
  for (const email of emails) {
    const domain = email.split("@")[1].toLowerCase();
    if (FREE_EMAIL_DOMAINS.has(domain)) freeEmails.push(email);
    else corporateEmails.push(email);
  }

  const urls = raw.match(/(?:https?:\/\/|www\.)[^\s<>"')\]]+/gi) || [];
  const nonMapUrls = urls.filter((u) => !/maps\.app\.goo\.gl|goo\.gl\/maps|google\.com\/maps/i.test(u));

  if (corporateEmails.length > 0) {
    verifiedInfo.push(`Includes a company-domain email (${corporateEmails[0]}).`);
  }
  if (nonMapUrls.length > 0) {
    verifiedInfo.push(`References a website (${nonMapUrls[0]}).`);
  }

  // Check for explicit registered company name or specific job role
  const hasCompanyIdentifier = /\b(?:pvt\.?\s*ltd\.?|private\s*limited|llp|inc\.?|corp\.?|technologies|solutions|infotech|bank|motors)\b/i.test(raw);
  const hasSpecificRole = /\b(?:software\s*(?:engineer|developer|intern)|backend|frontend|data\s*analyst|accountant|sales\s*executive|marketing\s*intern|ui\/ux|java|python|kotlin|android)\b/i.test(raw);

  if (hasCompanyIdentifier) {
    verifiedInfo.push("Mentions an organization/company entity name.");
  } else {
    missingInfo.push("No registered company name (such as Pvt Ltd / LLP) is clearly stated.");
  }

  if (hasSpecificRole) {
    verifiedInfo.push("Specifies a clear job or internship role.");
  } else {
    missingInfo.push("No specific job role, skills, or responsibilities are mentioned.");
  }

  if (corporateEmails.length === 0 && nonMapUrls.length === 0) {
    missingInfo.push("No official company website or corporate email address is provided.");
  }

  if (freeEmails.length > 0) {
    suspiciousIndicators.push(`Recruiter uses a free webmail address (${freeEmails[0]}) instead of an official company email.`);
    triggerPhrases.push(freeEmails[0]);
  }

  // 2. Contact check: personal mobile only
  const hasMobile = /(?:\+91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}\b/.test(`${sender} ${raw}`);
  if (hasMobile && corporateEmails.length === 0 && nonMapUrls.length === 0) {
    suspiciousIndicators.push("Only a personal mobile number is given as contact, with no company email or website.");
  }

  // 3. Silent walk-in lure signals (post-visit fee trap pattern)
  const localBranchBait = raw.match(/\b(?:nearest\s*branch|within\s*(?:\d+|10|15)\s*km|near\s*your\s*(?:home|location)|posting\s*(?:near|at\s*nearest))\b/i);
  if (localBranchBait) {
    suspiciousIndicators.push("Promises posting at 'nearest branch within X km' — a common hook used to draw applicants to walk-in fee traps.");
    triggerPhrases.push(localBranchBait[0]);
  }

  const offlineOnly = raw.match(/\b(?:offline\s*interview\s*only|online\s*interviews?\s*(?:are\s*)?not\s*available)\b/i);
  if (offlineOnly) {
    suspiciousIndicators.push("Insists on 'Offline Interview Only', which prevents remote verification and pressures candidates in person.");
    triggerPhrases.push(offlineOnly[0]);
  }

  const broadSalary = raw.match(/(?:₹|rs\.?)\s*([0-9,]{4,})\s*(?:-|–|to)\s*(?:₹|rs\.?)\s*([0-9,]{4,})/i);
  if (broadSalary && !hasSpecificRole) {
    suspiciousIndicators.push(`Shows a wide salary promise (${broadSalary[0]}) without stating the actual job role or required skills.`);
    triggerPhrases.push(broadSalary[0]);
  }

  const guaranteedHit = raw.match(/\b(?:100%\s*(?:job|placement|selection)\s*guarantee|guaranteed\s*(?:selection|job)|selected\s*without\s*interview|direct\s*joining)\b/i);
  if (guaranteedHit) {
    suspiciousIndicators.push("Claims guaranteed selection or direct joining without standard skill screening.");
    triggerPhrases.push(guaranteedHit[0]);
  }

  if (/\b(?:map\s*location|maps\.app\.goo\.gl|office\s*no\.?\s*\d+)\b/i.test(raw) && !hasCompanyIdentifier) {
    suspiciousIndicators.push("Shares a generic office room/map pin without naming the registered company operating there.");
  }

  // 4. Strong Fraud Indicators (explicit money, original docs, prepaid tasks)
  const feeMatch = raw.match(/\b(?:registration\s*(?:fee|charge)|training\s*(?:fee|charge)|interview\s*(?:fee|charge)|security\s*deposit|refundable\s*(?:fee|deposit)|uniform\s*(?:fee|charge)|id\s*card\s*(?:fee|charge)|laptop\s*deposit|processing\s*(?:fee|charge)|document\s*verification\s*(?:fee|charge)|pay\s*(?:₹|rs\.?)?\s*\d{3,5}\s*(?:for|before)\s*(?:joining|offer|slot))\b/i);
  if (feeMatch) {
    strongFraudIndicators.push(`Asks candidates to pay a fee or deposit ("${feeMatch[0]}"). Legitimate employers do not charge candidates to get hired.`);
    triggerPhrases.push(feeMatch[0]);
  }

  const certMatch = raw.match(/\b(?:submit|surrender|deposit|bring)\s+(?:your\s+)?original\s+(?:certificates?|marksheets?|degree|passport)\b/i);
  if (certMatch) {
    strongFraudIndicators.push(`Asks to submit/surrender original documents ("${certMatch[0]}"). Never hand over original certificates to an unverified recruiter.`);
    triggerPhrases.push(certMatch[0]);
  }

  const idEarlyMatch = raw.match(/\b(?:send|share|whatsapp)\s+(?:your\s+)?(?:aadhaar|pan\s*card|bank\s*passbook)\b/i);
  if (idEarlyMatch && corporateEmails.length === 0) {
    strongFraudIndicators.push(`Requests sensitive ID/bank documents ("${idEarlyMatch[0]}") before employer verification.`);
    triggerPhrases.push(idEarlyMatch[0]);
  }

  const taskJobMatch = raw.match(/\b(?:captcha\s*(?:typing|work|job)|like\s*youtube\s*(?:video|and\s*earn)|prepaid\s*task|telegram\s*(?:task|earning))\b/i);
  if (taskJobMatch) {
    strongFraudIndicators.push(`Matches paid-task / captcha job scam pattern ("${taskJobMatch[0]}").`);
    triggerPhrases.push(taskJobMatch[0]);
  }

  // Assess combined recruitment risk without accusing based on one weak item
  let recruitmentRiskLevel = "LOW_RISK";
  if (
    strongFraudIndicators.length >= 1 ||
    (suspiciousIndicators.length >= 3 && missingInfo.length >= 2) ||
    (suspiciousIndicators.length >= 2 && missingInfo.length >= 2 && verifiedInfo.length === 0)
  ) {
    recruitmentRiskLevel = "HIGH_RISK";
  } else if (suspiciousIndicators.length >= 1 || (missingInfo.length >= 2 && verifiedInfo.length === 0)) {
    recruitmentRiskLevel = "CAUTION";
  }

  const checklist = [
    "Search the exact company name + 'reviews' or 'MCA registration' before travelling.",
    "Check the company's official website careers page — verify whether they actually posted this role.",
    "Never pay any registration, training, ID card, uniform, or refundable security fee before or during an interview.",
    "Never hand over original marksheets, Aadhaar, PAN, or passport during a walk-in interview."
  ];

  return {
    isRecruitment: true,
    recruitmentRiskLevel,
    verifiedInfo,
    missingInfo,
    suspiciousIndicators,
    strongFraudIndicators,
    triggerPhrases: [...new Set(triggerPhrases)],
    checklist
  };
}
