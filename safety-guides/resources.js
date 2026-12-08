// Official Indian assistance portals, safety guides, and realistic demo examples
// (all sample names, phone numbers, and addresses are anonymized placeholders).

export const OFFICIAL_RESOURCES = {
  HELPLINE_1930: {
    id: "1930",
    name: "National Cyber Crime Helpline",
    contact: "1930",
    url: "tel:1930",
    whenToUse: "Call immediately (ideally within the golden hour) if money was debited or transferred to a scammer."
  },
  CYBERCRIME_PORTAL: {
    id: "cybercrime.gov.in",
    name: "National Cyber Crime Reporting Portal",
    contact: "https://cybercrime.gov.in/",
    url: "https://cybercrime.gov.in/",
    whenToUse: "File an official online complaint with screenshots, UPI IDs, URLs, and transaction references."
  },
  SANCHAR_SAATHI: {
    id: "sancharsaathi.gov.in",
    name: "Sanchar Saathi (Chakshu)",
    contact: "https://sancharsaathi.gov.in/",
    url: "https://sancharsaathi.gov.in/",
    whenToUse: "Report suspicious fraud calls, WhatsApp messages, and SMS attempts before losing money."
  },
  NCS_PORTAL: {
    id: "ncs.gov.in",
    name: "National Career Service (NCS)",
    contact: "https://www.ncs.gov.in/",
    url: "https://www.ncs.gov.in/",
    whenToUse: "Verify legitimate job openings and avoid unverified fee-charging recruitment traps."
  },
  STOPNCII: {
    id: "stopncii.org",
    name: "StopNCII.org",
    contact: "https://stopncii.org/",
    url: "https://stopncii.org/",
    whenToUse: "Prevent non-consensual intimate or morphed image sharing across participating platforms."
  }
};

export function selectContextualResources(domainIds = []) {
  const keys = new Set(["HELPLINE_1930", "CYBERCRIME_PORTAL", "SANCHAR_SAATHI"]);
  if (domainIds.includes("RECRUITMENT_FRAUD")) {
    keys.add("NCS_PORTAL");
  }
  if (domainIds.includes("IDENTITY_IMPERSONATION") || domainIds.includes("SOCIAL_ENGINEERING")) {
    keys.add("STOPNCII");
  }
  return [...keys].map((k) => OFFICIAL_RESOURCES[k]);
}

export const SAMPLE_MESSAGES = [
  {
    id: "walkin-bait",
    label: "Walk-In Interview Bait",
    channel: "WhatsApp",
    sender: "+91 90000 11223",
    text: `Congratulations! Your Interview ID has been created: INT-MH-0412
Your interview is scheduled for Tomorrow at 10:00 AM.
Venue: Room No. 4, Ground Floor, Commercial Complex, Dadar East, Mumbai - 400014
Map: https://maps.app.goo.gl/examplePin123
Job Location: Posting at the nearest branch within a 10 km radius of your location.
Salary: ₹20,000 - ₹45,000 per month (depending on interview).
Interview Mode: Offline Interview Only. Online interviews are not available.
Regards, HR Priya | 9000011223`
  },
  {
    id: "digital-arrest",
    label: "Digital Arrest Threat",
    channel: "WhatsApp / Video Call",
    sender: "+91 98000 44310",
    text: `URGENT NOTICE FROM MUMBAI CYBER CRIME CELL & FEDEX:
Your Aadhaar is linked to a seized parcel with illegal items. An FIR is registered under money laundering.
Stay on video call on camera — you are under DIGITAL ARREST. Do NOT tell anyone or disconnect.
Transfer Rs 45,000 to RBI Verification Account: rbi.verify.custody@okaxis immediately.`
  },
  {
    id: "homoglyph-kyc",
    label: "Lookalike Bank KYC SMS",
    channel: "SMS",
    sender: "VM-HDFCALRT",
    text: `Dear Customer, your HDFC B\u0430nk K.Y.C has expired today! Account will be blocked within 2 hours.
Update PAN immediately: https://hdfcb\u0430nk-kyc-update.top/verify
Share O.T.P with our agent to avoid account freeze.`
  },
  {
    id: "hinglish-alert",
    label: "Hinglish Loan / Fee Trap",
    channel: "WhatsApp",
    sender: "+91 97000 22109",
    text: `Aapka instant loan ₹2,00,000 approve ho gaya hai! Turant registration fee Rs 1,999 UPI pe bhejo warna offer band ho jayega: loan.desk@ybl`
  },
  {
    id: "real-bank",
    label: "Real Bank SMS (Safe)",
    channel: "SMS",
    sender: "AD-HDFCBK",
    text: `Your HDFC Bank Credit Card XX4812 statement for Nov 2026 is ready. Total due: Rs 4,210. Due date: 22 Dec 2026. View safely on https://www.hdfcbank.com. HDFC Bank never asks for OTP, PIN, or CVV.`
  }
];
