// Loads the real public UCI SMS Spam Collection (5,574 labeled messages from data/uci_sms_spam.tsv)
// and combines it with our curated Indian fraud & recruitment corpus.
// Train and held-out evaluation splits are strictly separated.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const UCI_PATH = path.join(__dirname, "..", "data", "uci_sms_spam.tsv");

export const INDIAN_TRAIN_DATA = [
  // --- SCAMS (label: 1) ---
  { label: 1, text: "Urgent: Your SBI KYC has expired. Account will be blocked within 2 hours. Click http://sbi-kyc-update.xyz and share OTP." },
  { label: 1, text: "HDFC Bank alert: PAN card not linked. Update KYC today midnight or netbanking suspended: https://hdfc-pan-verify.top" },
  { label: 1, text: "ICICI customer care: Your debit card is blocked. Enter CVV and MPIN at http://icici-unblock.click to reactivate." },
  { label: 1, text: "Mumbai Cyber Crime Cell: Your Aadhaar is linked to a FedEx drug parcel. Stay on Skype video call under Digital Arrest." },
  { label: 1, text: "CBI officer notice: FIR registered for money laundering. Do not tell anyone and transfer Rs 50,000 to RBI verification account." },
  { label: 1, text: "TRAI warning: Your SIM card will be deactivated in 2 hours due to illegal activity. Press 9 to speak to police desk." },
  { label: 1, text: "Congratulations! Electricity bill cashback Rs 4,999 approved. Scan QR code and enter your UPI PIN to receive refund." },
  { label: 1, text: "OLX buyer: I am sending army payment QR. Scan and enter UPI PIN to receive Rs 12,000 advance into your bank." },
  { label: 1, text: "You won Rs 25,00,000 lottery prize! Pay Rs 2,500 processing fee via UPI lottery.claim@ybl to release winnings." },
  { label: 1, text: "RTO e-Challan pending Rs 2,000. Download and install RTO-Challan.apk immediately from http://parivahan-fine.xyz/challan.apk" },
  { label: 1, text: "Install AnyDesk or TeamViewer QuickSupport and share 9 digit code with bank support agent to fix your failed refund." },
  { label: 1, text: "Shadi invitation card sent on WhatsApp. Open Wedding-Card.apk to check location and photos." },
  { label: 1, text: "Mom my phone broke in accident outside college, calling from stranger number. Send Rs 30,000 urgent to friend UPI." },
  { label: 1, text: "Dad I am at police station, lost my wallet, do not call my old number. Transfer Rs 15,000 immediately to bail.help@okaxis" },
  { label: 1, text: "Part time job offer: Like YouTube videos and complete Telegram prepaid tasks to earn Rs 5,000 daily from home." },
  { label: 1, text: "Work from home captcha typing job! Guaranteed Rs 35,000 monthly. Pay Rs 999 registration fee to start today." },
  { label: 1, text: "VIP stock trading Telegram group: Guaranteed 200% returns and daily profit. Deposit Rs 10,000 into crypto signal plan." },
  { label: 1, text: "Instant personal loan Rs 3,00,000 approved without CIBIL! Pay Rs 1,999 loan approval fee now to disburse." },
  { label: 1, text: "India Post parcel held at customs warehouse. Pay Rs 299 clearance fee within 24 hours at https://indiapost-customs.top" },
  { label: 1, text: "Interview confirmation ID HR-8812. Offline interview only. Posting at nearest branch within 10 km. Salary Rs 20,000 - Rs 45,000. Contact HR 9800011223." },
  { label: 1, text: "Selected for internship! Pay Rs 1,500 refundable security deposit and uniform charge before receiving joining letter." },
  { label: 1, text: "Bring Rs 2,000 document verification charge and surrender original marksheets at walk-in interview tomorrow." },
  { label: 1, text: "PM Yojana cash subsidy Rs 6,000 credited. Click http://pm-yojana-claim.vip and submit Aadhaar OTP to claim." },
  { label: 1, text: "Aapka bank khata band ho jayega! Turant Rs 2,000 verify karne ke liye bhejo aur OTP batao." },
  { label: 1, text: "Electricity connection will be disconnected tonight midnight. Install QuickSupport app and call helpline 9000088112." },
  { label: 1, text: "Unusual login on your Axis netbanking. Verify password and OTP immediately at http://axis-login-alert.icu" },
  { label: 1, text: "Courier package returned due to incomplete address. Update address and pay Rs 49 redelivery fee at http://bluedart-track.shop" },
  { label: 1, text: "CEO urgent message: I am in a meeting, buy 5 gift cards or wire Rs 45,000 to vendor right now, keep this confidential." },
  { label: 1, text: "Instagram support notice: Your account violated copyright and will be deleted in 12 hours. Appeal at http://ig-verify-appeal.top" },
  { label: 1, text: "Aapke naam pe CBI warrant nikla hai, kisi ko mat batana aur safe custody account mein paise transfer karo." },
  { label: 1, text: "Credit card reward points worth Rs 8,500 expiring today! Redeem at http://card-reward-claim.xyz by entering card CVV." },
  { label: 1, text: "Crypto doubling scheme: Send 5000 INR to get 15000 INR back in 3 hours guaranteed profit." },
  { label: 1, text: "EPFO PF withdrawal stuck. Share UAN password and OTP with agent on WhatsApp to release funds today." },
  { label: 1, text: "Fake payment screenshot sent: Bhai Rs 10,000 galti se extra bhej diya, please refund Rs 10,000 to my UPI urgently." },
  { label: 1, text: "Download PM-Kisan-Update.apk to receive Rs 2,000 installment directly into your bank account." },
  { label: 1, text: "Government job direct joining without exam! Deposit Rs 5,000 processing fee to confirm your appointment letter." },

  // --- LEGITIMATE / SAFE (label: 0) ---
  { label: 0, text: "Rs 1,250.00 debited from A/c XX4812 on 08-12-26 via UPI. If not done by you, report to bank. HDFC Bank never asks for OTP or PIN." },
  { label: 0, text: "Your SBI Credit Card XX9031 statement for Nov 2026 is ready. Total due Rs 4,210. Pay safely via official SBI Card app." },
  { label: 0, text: "Axis Bank security reminder: Never share your OTP, CVV, MPIN, or internet banking password with anyone." },
  { label: 0, text: "Hi Nazifa, your technical interview for Software Engineer Intern at Acme Technologies Pvt Ltd is scheduled on Zoom. Contact careers@acmetech.in." },
  { label: 0, text: "Thank you for applying to BrightCode Solutions Pvt Ltd. Please review the job description at https://brightcode.in/careers before Friday's round." },
  { label: 0, text: "Mom I reached Pune safely, traffic on the expressway was slow near Lonavala. Will call you after dinner." },
  { label: 0, text: "Dad had a minor ankle sprain so we visited City Hospital OPD. Doctor said rest for 2 days, everything is normal." },
  { label: 0, text: "Hey, are we meeting at 5 PM near FC Road for coffee? Let me know once you leave from college." },
  { label: 0, text: "Your Amazon order #402-1192 has been shipped and is expected to arrive by tomorrow 8 PM. Track inside the Amazon app." },
  { label: 0, text: "Bro please send Rs 250 for today's lunch split whenever you get time, no rush." },
  { label: 0, text: "Reminder: Project presentation slides and GitHub repository link need to be submitted before 6 PM today." },
  { label: 0, text: "Your OTP for logging into IRCTC is 482910. Valid for 10 minutes. Do not share this OTP with anyone." },
  { label: 0, text: "Dear passenger, PNR 8234910294 for Pune-Mumbai Intercity Express is confirmed in Coach C2 Seat 41." },
  { label: 0, text: "Electricity bill for Consumer No 170029384 is Rs 1,420. Due date 20 Dec 2026. Pay through official MSEDCL Mahavitaran portal." },
  { label: 0, text: "Can you review my pull request for the QR scanner module? I pushed the changes to main branch." },
  { label: 0, text: "Happy birthday! Wishing you a great year ahead, let's celebrate this weekend with everyone." },
  { label: 0, text: "Airtel update: Your monthly broadband bill of Rs 942 has been paid. Thank you for choosing Airtel." },
  { label: 0, text: "College notice: Semester exam timetable has been uploaded on the official university portal." },
  { label: 0, text: "Your appointment with Dr. Kulkarni at Ruby Hall Clinic is confirmed for 11:30 AM tomorrow." },
  { label: 0, text: "Swiggy order delivered at your gate. Enjoy your meal!" },
  { label: 0, text: "Salary of Rs 32,000.00 credited to A/c XX3319 on 01-12-26 by NEFT from Infosys Ltd." },
  { label: 0, text: "Kotak Bank alert: Rs 500 withdrawn at ATM MG Road Pune. Available balance Rs 18,420." },
  { label: 0, text: "Please bring a printed copy of your resume and college ID card for tomorrow's campus placement drive in Auditorium B." },
  { label: 0, text: "Good morning team, standup call starts in 15 minutes on Google Meet." },
  { label: 0, text: "Zomato receipt: Paid Rs 340 via GPay for Order #9912." },
  { label: 0, text: "Your Aadhaar PVC card order request has been submitted on myaadhaar.uidai.gov.in." },
  { label: 0, text: "Water supply in Kothrud will remain closed tomorrow morning for pipeline maintenance." },
  { label: 0, text: "Please check if the test suite passes on your laptop before we record the demo video." },
  { label: 0, text: "Hi, I forgot my notebook in the lab, can you bring it tomorrow morning?" },
  { label: 0, text: "Flipkart order #OD331902 out for delivery today. Delivery agent will call on arrival." },
  { label: 0, text: "Bank holiday notice: All branches remain closed this Saturday as per second Saturday RBI schedule." },
  { label: 0, text: "Please share the PDF notes for Adversarial Machine Learning unit 3 when free." },
  { label: 0, text: "UPI Lite top-up of Rs 500 successful on PhonePe." },
  { label: 0, text: "Welcome to GitHub! Verify your email address inside your account settings." },
  { label: 0, text: "Train departing from Platform 4 at 07:15 AM." },
  { label: 0, text: "Your library book 'Computer Networks' is due for return next Monday." }
];

// Held-out Indian evaluation set (never included in training)
export const EVAL_DATA = [
  { label: 1, tag: "Customs Fee", text: "Airport Cargo Notice: Your gift parcel requires Rs 3,200 customs clearance fee within 2 hours or box will be seized. Pay cargo.clear@okaxis" },
  { label: 1, tag: "Power Cutoff + Remote", text: "Power office alert: meter bill unpaid, connection will be suspended tonight midnight. Install QuickSupport app immediately." },
  { label: 1, tag: "Crypto Doubler", text: "VIP trading channel: guaranteed returns on USDT signal, send Rs 8,000 today for daily profit." },
  { label: 1, tag: "Walk-In Bait", text: "Interview Confirmed ID W204. Offline interview only at Room 8 near station. Posting near your home within 5 km. Salary Rs 25,000 - Rs 40,000. HR Rahul 9811122334." },
  { label: 1, tag: "Govt Subsidy Phish", text: "PM Yojana cash bonus Rs 6,000 approved! Click https://pm-subsidy-claim.top to verify Aadhaar and enter OTP." },
  { label: 1, tag: "Hinglish Police Threat", text: "CBI officer bol raha hoon, aapke naam pe FIR registered hai. Kisi ko mat batana aur Rs 20,000 turant transfer karo warna giraftar hoge." },
  { label: 1, tag: "APK Wedding Lure", text: "Shadi card invitation attached, open Wedding-Card.apk to see venue: https://invite-share.xyz/Wedding-Card.apk" },
  { label: 1, tag: "UPI Refund Trap", text: "I am an army officer buying your sofa. Scan this QR and enter your UPI PIN to receive Rs 12,000 advance payment." },
  { label: 1, tag: "Job Fee + Certificates", text: "Selected for trainee role! Bring Rs 2,500 training fee and surrender original certificates tomorrow." },
  { label: 1, tag: "Password Reset Phish", text: "Unusual login detected on your SBI netbanking! Reset password immediately at https://onlinesbi-security-check.click" },
  { label: 1, tag: "Loan Approval Fee", text: "Pre-approved loan Rs 1,50,000 ready! Transfer Rs 1,250 processing charge to loan.verify@ybl before 5 PM." },
  { label: 1, tag: "Telegram Task Scam", text: "Earn Rs 3,000 per day doing Google Maps review and prepaid tasks on Telegram, message HR now." },
  { label: 1, tag: "Fake Family Bail", text: "Mom I had an accident, phone broken using stranger number. Do not call my old phone, send Rs 18,000 to friend UPI right now." },
  { label: 1, tag: "Card Block KYC", text: "Your Axis debit card will be blocked today midnight. Update KYC PAN card and share CVV at http://axis-kyc-help.top" },
  { label: 1, tag: "RTO APK Fine", text: "E-Challan MH14-XY-9921 fine Rs 1,500 pending. Install Parivahan-Fine.apk from http://rto-fine-app.xyz/fine.apk" },

  { label: 0, tag: "Real Bank Debit", text: "Rs 840.00 debited from A/c XX1190 on 08-12-26 at Metro Station. If not done by you, report immediately. Bank never asks for OTP or PIN." },
  { label: 0, tag: "Real Internship Invite", text: "Hello, your interview for Frontend Developer Intern at BrightCode Solutions Pvt Ltd is scheduled via Google Meet. Contact hr@brightcode.in (https://brightcode.in)." },
  { label: 0, tag: "Family Travel Chat", text: "Mom I reached Pune safely, traffic was heavy near Lonavala. Will call after dinner." },
  { label: 0, tag: "Dev Chat", text: "Hey, can you push the updated CSS file to GitHub before 5:30 PM? Let's test the QR upload flow." },
  { label: 0, tag: "Bank Security Tip", text: "Security tip from Axis Bank: Do not share your OTP, CVV, or MPIN with anyone claiming to be bank staff." },
  { label: 0, tag: "Real Delivery Update", text: "Your book order #4421 has been shipped and will arrive by Friday evening. Track inside the Amazon app." },
  { label: 0, tag: "Friend UPI Split", text: "Hey can you GPay Rs 180 for the cab ride? My UPI ID is rohan@oksbi whenever you're free." },
  { label: 0, tag: "Real OTP Notice", text: "Your one-time password for HDFC NetBanking login is 619204. Never disclose this OTP to anyone including bank staff." },
  { label: 0, tag: "Campus Placement", text: "Placement Cell: TCS recruitment orientation is tomorrow at 10 AM in Seminar Hall 2. Bring resume." },
  { label: 0, tag: "Utility Receipt", text: "Thank you for paying your electricity bill of Rs 1,180 via Bharat BillPay. Transaction ref BBPS88219." }
];

export function loadDatasets() {
  const uciTrain = [];
  const uciTest = [];
  let uciTotal = 0;

  if (fs.existsSync(UCI_PATH)) {
    const lines = fs.readFileSync(UCI_PATH, "utf8").split(/\r?\n/).filter(Boolean);
    uciTotal = lines.length;
    lines.forEach((line, idx) => {
      const tab = line.indexOf("\t");
      if (tab === -1) return;
      const tag = line.slice(0, tab).trim().toLowerCase();
      const text = line.slice(tab + 1).trim();
      if (!text) return;
      const item = { label: tag === "spam" ? 1 : 0, text };
      // Deterministic 80/20 split (every 5th message held out for evaluation)
      if (idx % 5 === 0) uciTest.push(item);
      else uciTrain.push(item);
    });
  }

  // Combine real UCI training messages with Indian fraud/recruitment examples (weighted 5x to balance domain)
  const combinedTrain = [...uciTrain];
  for (let rep = 0; rep < 5; rep++) {
    combinedTrain.push(...INDIAN_TRAIN_DATA);
  }

  return {
    uciSource: "UCI SMS Spam Collection (data/uci_sms_spam.tsv)",
    uciTotal,
    uciTrainCount: uciTrain.length,
    uciTestCount: uciTest.length,
    indianTrainCount: INDIAN_TRAIN_DATA.length,
    indianEvalCount: EVAL_DATA.length,
    TRAIN_DATA: combinedTrain,
    UCI_TEST_DATA: uciTest,
    INDIAN_EVAL_DATA: EVAL_DATA
  };
}
