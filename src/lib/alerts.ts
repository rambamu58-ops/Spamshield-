import { analyzeMessageUrls } from "./analyzer";
import { predictFromLearned } from "./learner";
import type { AlertSettings, CallerTag, IncomingAlert, MessageChannel, Verdict } from "../types";

export const DEFAULT_ALERT_SETTINGS: AlertSettings = {
  vibrate: true,
  sound: true,
  voice: true,
  notifications: true,
  autoScanOnPaste: true,
  messageReadPermission: false,
  autoReadClipboardOnFocus: false,
  language: "hi",
};

const VIBRATION_PATTERNS: Record<Verdict, number[]> = {
  safe: [90],
  spam: [160, 90, 160],
  phishing: [280, 100, 280, 100, 420],
};

let audioCtx: AudioContext | null = null;

function getAudioContext(): AudioContext | null {
  if (typeof window === "undefined") return null;
  const Ctx = window.AudioContext || (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
  if (!Ctx) return null;
  if (!audioCtx) {
    audioCtx = new Ctx();
  }
  if (audioCtx.state === "suspended") {
    audioCtx.resume().catch(() => {});
  }
  return audioCtx;
}

export function canVibrate(): boolean {
  return typeof navigator !== "undefined" && typeof navigator.vibrate === "function";
}

export function triggerVibration(verdict: Verdict): boolean {
  if (!canVibrate()) return false;
  try {
    return navigator.vibrate(VIBRATION_PATTERNS[verdict]);
  } catch {
    return false;
  }
}

export function playAlertSound(verdict: Verdict): void {
  const ctx = getAudioContext();
  if (!ctx) return;

  try {
    const now = ctx.currentTime;
    const tones =
      verdict === "phishing"
        ? [
            { freq: 880, start: 0, dur: 0.16 },
            { freq: 620, start: 0.19, dur: 0.16 },
            { freq: 880, start: 0.38, dur: 0.22 },
          ]
        : verdict === "spam"
        ? [
            { freq: 580, start: 0, dur: 0.14 },
            { freq: 480, start: 0.18, dur: 0.18 },
          ]
        : [
            { freq: 523.25, start: 0, dur: 0.1 },
            { freq: 659.25, start: 0.11, dur: 0.16 },
          ];

    for (const tone of tones) {
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = verdict === "phishing" ? "square" : "sine";
      osc.frequency.setValueAtTime(tone.freq, now + tone.start);
      gain.gain.setValueAtTime(0.0001, now + tone.start);
      gain.gain.exponentialRampToValueAtTime(verdict === "phishing" ? 0.08 : 0.07, now + tone.start + 0.02);
      gain.gain.exponentialRampToValueAtTime(0.0001, now + tone.start + tone.dur);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start(now + tone.start);
      osc.stop(now + tone.start + tone.dur + 0.02);
    }
  } catch {
    // Ignore audio errors when autoplay is blocked
  }
}

export function getSpokenMessage(
  verdict: Verdict,
  riskScore: number,
  language: "hi" | "en",
  category?: string,
  callerTag?: CallerTag
): string {
  const safeScore = Math.round(riskScore);
  if (language === "hi") {
    if (verdict === "phishing") {
      return `Khatra! Yeh phishing scam message hai. Risk score ${safeScore} out of 100. Koi link mat kholo aur OTP ya UPI PIN share mat karo.`;
    }
    if (callerTag === "Promotion") {
      return `Dhyan dein! Yeh promotional ya marketing message lag raha hai. Zaroori na ho to offer link par click mat karo.`;
    }
    if (verdict === "spam") {
      return `Savdhaan! Yeh spam ya suspicious message lag raha hai. Risk score ${safeScore}. Anjaan link par click mat karo.`;
    }
    if (callerTag === "Company / Bank") {
      return `Yeh verified company ya bank ka normal alert lag raha hai. Phir bhi OTP kisi ko mat batana.`;
    }
    return `Yeh message safe lag raha hai. Risk score ${safeScore}. Phir bhi apna OTP kisi ko mat batana.`;
  }

  const label = category ? ` (${category})` : "";
  if (verdict === "phishing") {
    return `Warning! Phishing threat detected${label}. Risk score ${safeScore} out of 100. Do not open any link or share your OTP or UPI PIN.`;
  }
  if (callerTag === "Promotion") {
    return `Heads up! This looks like a promotional or marketing message. Ignore it unless you requested this offer.`;
  }
  if (verdict === "spam") {
    return `Caution! This looks like spam${label}. Risk score ${safeScore} out of 100. Avoid tapping unfamiliar links.`;
  }
  if (callerTag === "Company / Bank") {
    return `This appears to be a routine message from a company or bank. Still keep your OTP private.`;
  }
  return `This message appears safe. Risk score ${safeScore} out of 100. Always keep your OTP private.`;
}

export function speakVerdict(text: string, language: "hi" | "en"): void {
  if (typeof window === "undefined" || !("speechSynthesis" in window)) return;
  try {
    window.speechSynthesis.cancel();
    const utterance = new SpeechSynthesisUtterance(text);
    utterance.rate = 1.0;
    utterance.pitch = 1.0;
    utterance.lang = language === "hi" ? "hi-IN" : "en-IN";
    const voices = window.speechSynthesis.getVoices();
    const preferred =
      voices.find((v) => v.lang.toLowerCase().startsWith(language === "hi" ? "hi-in" : "en-in")) ||
      voices.find((v) => v.lang.toLowerCase().startsWith(language === "hi" ? "hi" : "en"));
    if (preferred) utterance.voice = preferred;
    window.speechSynthesis.speak(utterance);
  } catch {
    // Ignore speech synthesis errors
  }
}

export function getNotificationPermission(): NotificationPermission | "unsupported" {
  if (typeof window === "undefined" || !("Notification" in window)) return "unsupported";
  return Notification.permission;
}

export async function requestNotificationPermission(): Promise<NotificationPermission | "unsupported"> {
  if (typeof window === "undefined" || !("Notification" in window)) return "unsupported";
  try {
    return await Notification.requestPermission();
  } catch {
    return Notification.permission;
  }
}

export function sendBrowserNotification(title: string, body: string, verdict: Verdict): void {
  if (typeof window === "undefined" || !("Notification" in window)) return;
  if (Notification.permission !== "granted") return;
  try {
    new Notification(title, {
      body,
      tag: `spamshield-${verdict}`,
      requireInteraction: verdict === "phishing",
    });
  } catch {
    // Ignore notification errors in restricted iframes
  }
}

export function triggerAlertEffects(alert: IncomingAlert, settings: AlertSettings): void {
  if (settings.vibrate) {
    triggerVibration(alert.verdict);
  }
  if (settings.sound) {
    playAlertSound(alert.verdict);
  }
  if (settings.voice) {
    speakVerdict(alert.spokenText, settings.language);
  }
  if (settings.notifications) {
    const tag = alert.callerTag ? `[${alert.callerTag}] ` : "";
    const senderLabel = alert.sender ? ` · ${alert.sender}` : "";
    const headline =
      alert.verdict === "phishing"
        ? `${tag}${alert.title} (${alert.riskScore}/100)${senderLabel}`
        : alert.verdict === "spam"
        ? `${tag}${alert.title} (${alert.riskScore}/100)${senderLabel}`
        : `${tag}${alert.title}${senderLabel}`;
    sendBrowserNotification(headline, alert.message.slice(0, 140), alert.verdict);
  }
}

/**
 * Fast, zero-latency local pre-scanner for instant alerts the moment a message
 * arrives or is pasted (before calling Gemini for full explanation).
 */
export function instantHeuristicScan(
  message: string,
  channel: MessageChannel = "SMS",
  sender = "",
  language: "hi" | "en" = "hi"
): IncomingAlert {
  const text = message.trim();
  const lower = text.toLowerCase();
  const cleanSender = sender.trim();
  const urls = analyzeMessageUrls(text);
  const reasons: string[] = [];
  let score = 0;

  if (urls.length > 0) {
    const worst = urls.reduce((m, c) => (c.riskScore > m.riskScore ? c : m), urls[0]);
    score = Math.max(score, worst.riskScore);
    if (worst.flags.length > 0) {
      reasons.push(worst.flags[0]);
    }
  }

  const highRiskRules: Array<{ regex: RegExp; weight: number; reason: string }> = [
    { regex: /\b(kyc|pan|aadha?ar)\b.{0,35}\b(expire|suspend|block|update|pending|band|link)\b/i, weight: 46, reason: "Urgent KYC / PAN / Aadhaar blocking threat." },
    { regex: /\b(electricity|power|bijli|bescom|msedcl|bses|tata\s*power|gas\s*bill|water\s*bill)\b.{0,45}\b(disconnect|cut|kat|tonight|aaj\s*raat|9:?30|unpaid|pending)\b/i, weight: 48, reason: "Utility bill disconnection threat." },
    { regex: /\b(digital\s*arrest|cbi|ncb|ed\s*notice|customs|fedex|police\s*case|money\s*laundering|warrant|illegal\s*parcel)\b/i, weight: 58, reason: "Digital arrest / fake authority scam pattern." },
    { regex: /\.(apk|exe|scr|bat|msi)\b/i, weight: 55, reason: "Contains or asks to install a risky app file (.apk/.exe)." },
    { regex: /\b(wedding|sha?di|invitation|pm\s*kisan|yojana|challan|e-?challan|rto)\b.{0,45}\b(apk|download|install|open|click|link|fine|pay)\b/i, weight: 48, reason: "Common Indian APK/e-challan/yojana phishing lure." },
    { regex: /\b(credit\s*card|debit\s*card|reward\s*points?|cashback)\b.{0,35}\b(expire|redeem|claim|block|suspend|today)\b/i, weight: 44, reason: "Fake reward point / card expiry phishing lure." },
    { regex: /\b(income\s*tax|itr|tax\s*refund|refund\s*approved)\b.{0,40}\b(click|verify|link|claim|account|update)\b/i, weight: 46, reason: "Fake tax refund phishing attempt." },
    { regex: /\b(sim\s*(card)?|trai|telecom|number)\b.{0,40}\b(block|deactivate|disconnect|band|24\s*(hr|hour|ghante))\b/i, weight: 46, reason: "Fake TRAI / SIM deactivation threat." },
    { regex: /\b(update\s*immediately|account\s*will\s*be\s*blocked|avoid\s*suspension|within\s*24\s*hours|band\s*ho\s*jayega|abhi\s*update\s*karo|turant\s*click)\b/i, weight: 32, reason: "High-pressure urgency language." },
    { regex: /\b(parcel|package|india\s*post|dhl|bluedart|delhivery)\b.{0,45}\b(incomplete|address|warehouse|re-?delivery|customs|hold|stuck)\b/i, weight: 42, reason: "Fake parcel / courier delivery scam." },
    { regex: /\b(scan\s*qr|qr\s*code|enter\s*(upi\s*)?pin\s*to\s*receive|pin\s*daalo\s*paisa)\b/i, weight: 52, reason: "UPI QR / PIN receive-money trap." },
    { regex: /\b(video\s*leak|sextortion|webcam|blackmail|nude|delete\s*video)\b/i, weight: 60, reason: "Extortion / blackmail threat pattern." },
    { regex: /\b(link\s*par\s*click|click\s*here\s*to\s*claim|tap\s*below\s*to\s*verify|is\s*link\s*se)\b/i, weight: 28, reason: "Pushes you to click a suspicious link." },
    { regex: /\b(drive\.google\.com|mediafire\.com|mega\.nz|dropbox\.com|wetransfer\.com|gofile\.io|t\.me)\b/i, weight: 38, reason: "Suspicious external file-download link (Drive / cloud host)." },
    { regex: /\.(zip|rar|7z|docm|xlsm|html?)\b/i, weight: 42, reason: "Risky archive or macro-enabled file attachment." },
    { regex: /\b(file|document|photo|card|video|pdf|invoice|bill|list|statement)\b.{0,35}\b(bheja|bhej\s*raha|bhej\s*rahi|download|install|open\s*karo|kholo|dekh\s*lo)\b/i, weight: 34, reason: "Pushes you to download or open an unsolicited file." },
  ];

  const spamRules: Array<{ regex: RegExp; weight: number; reason: string }> = [
    { regex: /\b(earn|kamaye|ghar\s*baithe|work\s*from\s*home|part.?time|youtube\s*like|hotel\s*rating|telegram|daily\s*task)\b/i, weight: 36, reason: "Suspicious part-time job / task lure." },
    { regex: /\b(stock\s*tips?|share\s*market|ipo\s*allotment|guaranteed\s*return|paisa\s*double|crypto|usdt|trading\s*group|whatsapp\s*group)\b/i, weight: 40, reason: "High-risk investment / trading group spam." },
    { regex: /\b(pre.?approved|zero\s*paperwork|personal\s*loan|instant\s*loan|limited.{0,12}offer|reply\s*yes|free\s*recharge)\b/i, weight: 32, reason: "Unsolicited loan, offer, or free recharge spam." },
    { regex: /\b(congratulations|badhai|lottery|kbc|lucky\s*draw|prize|winner|jackpot|crore|jeeta)\b/i, weight: 42, reason: "Lottery or prize winning claim." },
    { regex: /^\s*\+(?!91)\d{1,3}/, weight: 22, reason: "Foreign sender number." },
  ];

  for (const rule of highRiskRules) {
    if (rule.regex.test(text)) {
      score += rule.weight;
      reasons.push(rule.reason);
    }
  }
  // Ignore legitimate warnings like "Do NOT share this OTP with anyone" / "OTP kisi ko mat batana"
  const textWithoutSafeWarnings = text.replace(
    /\b(do\s+not|don'?t|never|avoid|please\s+do\s+not|please\s+don'?t)\s+(ever\s+)?(share|send|disclose|give|tell)\b.{0,30}\b(otp|upi\s*pin|mpin|cvv|password)\b|\b(otp|upi\s*pin|mpin|cvv)\b.{0,25}\b(kisi\s+ko\s+)?(mat\s+bata\w*|mat\s+bhej\w*|share\s+na\s+kar\w*)/gi,
    " "
  );
  if (
    /\b(share|send|tell|give|bhejo|batao|bata\s*do)\b.{0,20}\b(otp|upi\s*pin|mpin|cvv|password)\b|\b(otp|upi\s*pin|mpin|cvv)\b.{0,18}\b(bhejo|batao|bata\s*do)\b/i.test(
      textWithoutSafeWarnings
    )
  ) {
    score += 60;
    reasons.push("Directly asks you to share OTP, PIN, or CVV.");
  }
  for (const rule of spamRules) {
    if (rule.regex.test(text) || (cleanSender && rule.regex.test(cleanSender))) {
      score += rule.weight;
      reasons.push(rule.reason);
    }
  }

  // Personal 10-digit Indian mobile claiming to be a bank, telecom, utility, or govt body
  const mentionsInstitution =
    /\b(sbi|hdfc|icici|axis|kotak|pnb|bob|canara|yono|paytm|phonepe|gpay|npci|bescom|msedcl|bses|trai|uidai|epfo|income\s*tax|india\s*post|rto|police|cbi)\b/i.test(
      text
    );
  const looksLikePersonalMobile = /^(?:\+?91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}$/.test(cleanSender);
  if (mentionsInstitution && looksLikePersonalMobile) {
    score += 34;
    reasons.push("Sent from a personal mobile number claiming to be an official institution.");
  }

  // Legitimate safety OTP reminder reduction (only when no high-risk lure was triggered)
  const hasDoNotShare = /\b(do\s+not\s+share|never\s+share|kisi\s+ko\s+mat\s+bata)\b.{0,28}\botp\b/i.test(lower);
  const hasOnlySafeLinks = urls.every((u) => u.verdict === "safe");
  if (hasDoNotShare && hasOnlySafeLinks && score < 35) {
    score = Math.max(0, score - 25);
  }

  // Truecaller-style Indian DLT sender header & promotional detection
  const dltHeaderMatch = /^[A-Z]{2}-([A-Z0-9]{4,9})(?:-([PTSG]))?$/i.exec(cleanSender);
  const dltSuffix = dltHeaderMatch?.[2]?.toUpperCase();
  const isKnownCompanyHeader = Boolean(
    dltHeaderMatch &&
      /(HDFC|SBI|ICICI|AXIS|KOTAK|PNB|BOB|INDUS|PAYTM|PHNPE|GPAY|SWIGGY|ZOMATO|AMAZON|AMZN|FLPKRT|AIRTEL|JIO|VODA|VI|BSNL|UBER|OLA|IRCTC|INDPST|UIDAI|EPFO|ITD|MYNTRA|MEESHO|NYKAA|BLUDRT|DLHVRY)/i.test(
        dltHeaderMatch[1]
      )
  );
  const isPromoHeader = dltSuffix === "P";
  const hasPromoKeywords =
    /\b(flat\s*\d+\s*%|up\s*to\s*\d+\s*%\s*off|discount|coupon|promo\s*code|mega\s*sale|festive\s*offer|limited\s*(time|period|festive)\s*offer|buy\s*1\s*get\s*1|t&c\s*apply|reply\s*stop|unsubscribe|opt\s*out|pre.?approved|special\s*offer|claim\s*now)\b/i.test(
      text
    );
  const isCompanyAlertText =
    /\b(otp\s+for|debited|credited|avl\s*bal|available\s*balance|order\s+(confirmed|shipped|delivered)|out\s+for\s+delivery|bill\s+generated|statement\s+ready)\b/i.test(
      text
    );

  if ((isPromoHeader || hasPromoKeywords) && score < 60) {
    score = Math.max(score, 32);
    reasons.push(
      isPromoHeader
        ? `Sent from a promotional DLT header (${cleanSender}).`
        : "Contains promotional / marketing offer keywords."
    );
  }

  // Consult on-device learned patterns from previously scanned or corrected messages
  const learned = predictFromLearned(cleanSender, text);
  let learnedNote: string | undefined;
  if (learned) {
    learnedNote = learned.reason;
    // Never let learned "Safe" downgrade a clear high-risk phishing rule/URL
    if (score < 60) {
      if (learned.tag === "Scam / Phishing" && learned.confidence >= 60) {
        score = Math.max(score, 72);
        reasons.unshift(learned.reason);
      } else if (learned.tag === "Spam" && learned.confidence >= 60) {
        score = Math.max(score, 40);
        reasons.unshift(learned.reason);
      } else if (learned.tag === "Promotion" && learned.confidence >= 55) {
        score = Math.max(score, 32);
        reasons.unshift(learned.reason);
      } else {
        reasons.push(learned.reason);
      }
    }
  }

  // Deduplicate reasons
  const uniqueReasons = Array.from(new Set(reasons));

  const finalScore = Math.max(0, Math.min(100, score));
  const verdict: Verdict = finalScore >= 60 ? "phishing" : finalScore >= 25 ? "spam" : "safe";

  let callerTag: CallerTag;
  let title: string;
  if (verdict === "phishing") {
    callerTag = "Scam / Phishing";
    title = "Phishing Risk Detected";
  } else if (
    isPromoHeader ||
    (hasPromoKeywords && verdict === "spam") ||
    (learned?.tag === "Promotion" && learned.confidence >= 55)
  ) {
    callerTag = "Promotion";
    title = "Promotional / Marketing Message";
  } else if (verdict === "spam") {
    callerTag = "Spam";
    title = "Likely Spam Message";
  } else if (
    isKnownCompanyHeader ||
    dltSuffix === "S" ||
    dltSuffix === "T" ||
    dltSuffix === "G" ||
    (isCompanyAlertText && !looksLikePersonalMobile) ||
    (learned?.tag === "Company / Bank" && learned.confidence >= 60)
  ) {
    callerTag = "Company / Bank";
    title = "Company / Bank Alert";
    if (uniqueReasons.length === 0) {
      uniqueReasons.push(
        cleanSender
          ? `Matches official service header pattern (${cleanSender}) with no scam links.`
          : "Looks like a routine service or transaction alert."
      );
    }
  } else {
    callerTag = "Safe";
    title = "Looks Safe (Quick Check)";
  }

  return {
    id: `alert_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
    verdict,
    riskScore: finalScore,
    title,
    callerTag,
    learnedNote,
    message: text,
    channel,
    sender: cleanSender || undefined,
    reasons: uniqueReasons.slice(0, 3),
    spokenText: getSpokenMessage(verdict, finalScore, language, undefined, callerTag),
  };
}
