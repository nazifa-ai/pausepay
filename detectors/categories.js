// Extensible behavioral and domain indicator registry.
// Adding a new scam category only requires adding an entry here.

export const NEGATION_AND_SAFE_PATTERNS = [
  /\b(?:never|do\s*not|don'?t|mat)\s+(?:share|give|tell|enter|disclose)\s+(?:your\s+)?(?:otp|pin|mpin|cvv|password|aadhaar)\b/gi,
  /\b(?:if\s*not\s*done\s*by\s*you|not\s*you\??)[,\s]*(?:report|call|contact|block)[^.!?\n]*/gi,
  /\b(?:report\s*if\s*unauthorized)\b/gi,
  /\b(?:debited|credited)\s+(?:by|from|to)\s+(?:a\/c|acct|account)\s*[x*\d]+/gi,
  /\b(?:statement|bill)\s+(?:for\s+\w+\s+\d{4}\s+)?is\s+ready\b/gi
];

export const BEHAVIOR_SIGNALS = {
  CREDENTIAL_SOLICITATION: {
    label: "Asks for OTP, PIN, CVV, or password",
    weight: 35,
    whatCouldHappen: "Sharing an OTP, PIN, or password lets an attacker take over your bank account or authorize unauthorized transfers.",
    patterns: [
      /\b(?:share|enter|send|provide|submit|type|tell|verify|confirm|batao|bhejo)\s+(?:your\s+)?(?:otp|cvv|mpin|upi\s*pin|atm\s*pin|netbanking\s*password|login\s*password|passcode)\b/gi,
      /\b(?:otp|pin|cvv)\s+(?:bhejo|batao|share\s*karo|enter\s*karo)\b/gi
    ]
  },
  PAYMENT_OR_FEE_DEMAND: {
    label: "Demands money, fee, deposit, or transfer",
    weight: 30,
    whatCouldHappen: "You could lose money immediately, and scammers often follow a small initial fee with larger demands.",
    patterns: [
      /\b(?:transfer|send|pay|deposit|jama\s*karo|bhejo)\b.{0,35}(?:₹|rs\.?|inr|\d{3,6})/gi,
      /\b(?:registration\s*fee|processing\s*fee|security\s*deposit|refundable\s*deposit|training\s*fee|customs\s*duty|clearance\s*fee|parcel\s*charge|verification\s*fee|loan\s*approval\s*fee|document\s*charge)\b/gi,
      /\b(?:rbi\s*verification\s*account|safe\s*custody\s*account|bail\s*money|prepaid\s*task)\b/gi
    ]
  },
  LINK_OR_VERIFICATION_LURE: {
    label: "Pressures you to click a link or reset/verify an account",
    weight: 22,
    whatCouldHappen: "The link may open a fake login page that steals your banking credentials or card details.",
    patterns: [
      /\b(?:click|tap|open|visit)\s+(?:the\s+)?(?:link|url|below|here)\b/gi,
      /\b(?:update|verify|complete|reactivate)\s+(?:your\s+)?(?:kyc|pan|aadhaar|bank\s*account|card|password)\b/gi,
      /\b(?:password\s*reset|unusual\s*login|verify\s*account\s*now)\b/gi
    ]
  },
  DEVICE_TAKEOVER_LURE: {
    label: "Asks to install an .apk file or screen-sharing app",
    weight: 42,
    whatCouldHappen: "Unknown .apk installers and remote-access apps can read your SMS OTPs and control your phone remotely.",
    patterns: [
      /\.apk\b/gi,
      /\b(?:anydesk|teamviewer|quicksupport|rustdesk|screen\s*share|remote\s*access|ammyy)\b/gi,
      /\b(?:download|install)\s+(?:this\s+)?(?:app|update|file|challan|support\s*tool)\b/gi
    ]
  },
  URGENCY_OR_INTIMIDATION: {
    label: "Creates artificial urgency, fear, or secrecy",
    weight: 24,
    whatCouldHappen: "Scammers use countdowns, arrest threats, or secrecy rules to stop you from verifying with family or your bank.",
    patterns: [
      /\b(?:within\s*(?:\d+|two|24)\s*(?:hours?|hrs?|minutes?|mins?)|today\s*midnight|turant|jaldi\s*karo)\b/gi,
      /\b(?:account\s*(?:will\s*be\s*)?(?:blocked|suspended|frozen|closed)|khata\s*band|sim\s*(?:will\s*be\s*)?(?:blocked|deactivated)|arrest\s*warrant|digital\s*arrest|fir\s*registered|giraftar|jail|legal\s*action)\b/gi,
      /\b(?:don'?t\s*tell\s*anyone|kisi\s*ko\s*mat\s*batana|don'?t\s*disconnect|stay\s*on\s*(?:camera|video\s*call))\b/gi
    ]
  },
  AUTHORITY_OR_IMPERSONATION: {
    label: "Claims to be police, government, bank, courier, or distressed family",
    weight: 22,
    whatCouldHappen: "Impersonators borrow trusted authority or emotional panic to bypass your normal caution.",
    patterns: [
      /\b(?:cyber\s*crime\s*cell|cbi|ncb|ed\b|trai|customs\s*department|narcotics|income\s*tax|sebi|rbi\s*officer)\b/gi,
      /\b(?:fedex|dhl|bluedart|india\s*post|parcel\s*(?:seized|held|stuck))\b/gi,
      /\b(?:new\s*number|phone\s*(?:broken|stolen)|friend'?s\s*(?:upi|number)|ceo\s*urgent|boss\s*urgent)\b/gi
    ]
  },
  UNREALISTIC_REWARD_OR_INVESTMENT: {
    label: "Promises easy rewards, cashback, lottery, or guaranteed profits",
    weight: 26,
    whatCouldHappen: "No legitimate company offers guaranteed daily returns or asks for a fee/PIN to release a prize or refund.",
    patterns: [
      /\b(?:guaranteed\s*returns?|double\s*(?:your\s*)?money|daily\s*profit|vip\s*trading|crypto\s*signal|100%\s*profit)\b/gi,
      /\b(?:lottery\s*winner|won\s*(?:a\s*)?(?:prize|car|iphone|crore)|pm\s*yojana\s*cash|free\s*subsidy\s*claim)\b/gi,
      /\b(?:part[-\s]?time\s*task|like\s*youtube|google\s*maps\s*review|captcha\s*job|data\s*entry\s*earn)\b/gi
    ]
  }
};

export const DOMAIN_CATEGORIES = [
  {
    id: "FINANCIAL_FRAUD",
    name: "Financial & Payment Fraud",
    keywords: /\b(upi|refund|cashback|collect\s*request|loan|credit\s*card|debit\s*card|kyc|bank\s*account|investment|trading|crypto|ponzi|lottery|prize|subsidy|insurance|sebi|rbi|khata|paise)\b/i,
    helplineFocus: ["1930", "cybercrime.gov.in"]
  },
  {
    id: "IDENTITY_IMPERSONATION",
    name: "Identity & Authority Impersonation",
    keywords: /\b(digital\s*arrest|police|cbi|ed\b|customs|trai|cyber\s*cell|support\s*team|customer\s*care|hospital|accident|bail|new\s*number|ceo|giraftar)\b/i,
    helplineFocus: ["1930", "112", "sancharsaathi.gov.in"]
  },
  {
    id: "PHISHING_SECURITY",
    name: "Phishing & Account Security Threat",
    keywords: /\b(otp|password|reset|verify\s*account|suspended|blocked|login|cvv|mpin|click\s*(?:here|link)|update\s*pan|aadhaar)\b/i,
    helplineFocus: ["1930", "cybercrime.gov.in", "sancharsaathi.gov.in"]
  },
  {
    id: "MALWARE_DEVICE",
    name: "Malware & Remote Device Takeover",
    keywords: /(\.apk\b|\b(anydesk|teamviewer|quicksupport|rustdesk|screen\s*share|remote\s*access|virus\s*alert|system\s*infected|e[-\s]?challan)\b)/i,
    helplineFocus: ["1930", "cybercrime.gov.in"]
  },
  {
    id: "RECRUITMENT_FRAUD",
    name: "Recruitment & Internship Fraud",
    keywords: /\b(job|internship|interview|hr\b|hr\s|offer\s*letter|joining|walk[-\s]?in|salary|stipend|branch|placement|work\s*from\s*home|data\s*entry|captcha|naukri)\b/i,
    helplineFocus: ["ncs.gov.in", "1930", "cybercrime.gov.in"]
  },
  {
    id: "ECOMMERCE_DELIVERY",
    name: "Delivery, Parcel & Marketplace Fraud",
    keywords: /\b(parcel|courier|fedex|dhl|customs|delivery\s*fee|olx|quikr|buyer|advance\s*payment|payment\s*screenshot|order\s*refund)\b/i,
    helplineFocus: ["1930", "cybercrime.gov.in"]
  }
];
