import type { SamplePreset } from "../types";

export const MESSAGE_PRESETS: SamplePreset[] = [
  {
    id: "sbi-kyc",
    label: "Bank KYC Expiry",
    channel: "SMS",
    sender: "+91 81004 92318",
    message:
      "Dear customer, your SBI YONO account will be blocked today because PAN & KYC is expired. Update immediately at http://sbi-kyc-update.xyz/verify to avoid suspension.",
    expectedHint: "phishing",
  },
  {
    id: "electricity-cut",
    label: "Electricity Disconnection",
    channel: "SMS",
    sender: "+91 93412 00914",
    message:
      "URGENT: Your electricity power will be disconnected tonight at 9:30 PM from BESCOM because last month bill was not updated. Call officer 98210XXXXX or pay now: https://bit.ly/3xPowerBill or install http://198.51.100.42/ebill.apk",
    expectedHint: "phishing",
  },
  {
    id: "whatsapp-job",
    label: "Part-Time Job Offer",
    channel: "WhatsApp",
    sender: "+44 7700 900412",
    message:
      "Hello! I am HR manager. Work from home 30 mins daily liking YouTube videos and earn Rs 3,000 - Rs 8,000/day. Instant UPI payment! Join Telegram task group: https://tinyurl.com/daily-task-india",
    expectedHint: "spam",
  },
  {
    id: "india-post",
    label: "India Post Parcel",
    channel: "SMS",
    sender: "JD-INDPST",
    message:
      "Your India Post package arrived at warehouse but cannot be delivered due to incomplete address. Please confirm within 24 hours: https://indiapost-parcel.top/re-delivery",
    expectedHint: "phishing",
  },
  {
    id: "promo-loan",
    label: "Pre-Approved Loan",
    channel: "WhatsApp",
    sender: "+91 98111 44552",
    message:
      "Congratulations! You are eligible for a ZERO paperwork Personal Loan of Rs 5,00,000 at 6.5% interest. Limited festive offer ends tonight! Reply YES to claim now.",
    expectedHint: "spam",
  },
  {
    id: "safe-otp",
    label: "Genuine Bank OTP",
    channel: "SMS",
    sender: "VM-HDFCBK",
    message:
      "482910 is your OTP for a transaction of Rs 1,250.00 at SWIGGY using HDFC Bank Card XX4821. Valid for 10 mins. Do NOT share this OTP with anyone, even bank staff. Official info: https://www.hdfcbank.com",
    expectedHint: "safe",
  },
];

export const LINK_PRESETS = [
  {
    label: "Fake SBI KYC (.xyz)",
    url: "http://sbi-kyc-update.xyz/verify",
  },
  {
    label: "Masked Shortener",
    url: "https://bit.ly/3xPowerBill",
  },
  {
    label: "IP + APK Malware",
    url: "http://198.51.100.42/rto-challan.apk",
  },
  {
    label: "Official HDFC Site",
    url: "https://www.hdfcbank.com",
  },
];

export const INDIA_SCAM_GUIDE = [
  {
    title: "Fake Bank KYC & PAN Expiry",
    channel: "SMS · WhatsApp",
    howItWorks:
      "Claims your SBI, HDFC, ICICI, or Paytm account will be blocked today unless you verify KYC through a lookalike link.",
    redFlag:
      "Sent from a personal 10-digit mobile number with links ending in .xyz, .top, or shortened URLs.",
    action: "Never update KYC via SMS links. Open your official bank app or visit the branch.",
  },
  {
    title: "Electricity Bill Disconnection",
    channel: "SMS · WhatsApp",
    howItWorks:
      "Threatens power cut at 9:30 PM tonight and pushes you to call a personal number or download an APK file.",
    redFlag:
      "Real power boards (BESCOM, MSEDCL, Tata Power, BSES) never ask you to install an APK from WhatsApp.",
    action: "Check pending dues directly inside your official state electricity app or BBPS.",
  },
  {
    title: "UPI Collect & Refund Trap",
    channel: "WhatsApp · Calls",
    howItWorks:
      "A buyer or support agent says they sent money or a refund and asks you to approve a request by entering your UPI PIN.",
    redFlag: "Remember: You NEVER need to enter your UPI PIN to receive money.",
    action: "Decline the collect request immediately and block the caller.",
  },
  {
    title: "Digital Arrest & Courier Scam",
    channel: "Calls · WhatsApp Video",
    howItWorks:
      "Impersonates CBI, Mumbai Police, Customs, or FedEx claiming drugs or illegal passports were found in a parcel under your Aadhaar.",
    redFlag:
      "Forces you to stay on a Skype/WhatsApp video call and transfer money to a 'verification account'.",
    action: "Hang up immediately. Indian police never conduct 'digital arrests' over video calls.",
  },
  {
    title: "Part-Time Job & Rating Tasks",
    channel: "WhatsApp · Telegram",
    howItWorks:
      "Offers Rs 3,000–8,000/day for liking YouTube videos or rating hotels, pays a small amount first, then demands 'prepaid deposits'.",
    redFlag: "International sender numbers (+44, +62, +84) directing you to Telegram groups.",
    action: "Do not pay any deposit or task fee. Block and report the number on WhatsApp.",
  },
  {
    title: "Fake India Post & E-Challan APK",
    channel: "SMS",
    howItWorks:
      "Claims a parcel is stuck or a traffic challan is overdue, linking to a fake .top domain or a malicious .apk download.",
    redFlag:
      "Asks for small re-delivery fees (Rs 5–25) to capture card details or install spyware.",
    action: "Track parcels only on indiapost.gov.in and challans on echallan.parivahan.gov.in.",
  },
];

export const OFFICIAL_INDIA_HELPLINES = [
  {
    label: "National Cyber Crime Helpline",
    value: "1930",
    detail: "Call immediately (golden hour) if money was stolen or UPI fraud occurred.",
  },
  {
    label: "Cyber Crime Reporting Portal",
    value: "cybercrime.gov.in",
    detail: "File an official complaint for phishing, financial fraud, or digital arrest scams.",
  },
  {
    label: "Chakshu (Sanchar Saathi)",
    value: "sancharsaathi.gov.in",
    detail: "Report suspected fraud SMS, WhatsApp messages, and scam calls before losing money.",
  },
  {
    label: "TRAI Spam & DND Report",
    value: "1909",
    detail: "Forward spam SMS or call 1909 to report pesky marketing and promotional messages.",
  },
];
