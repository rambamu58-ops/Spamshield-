import type { UrlAnalysis, UrlCheckSignal, Verdict } from "../types";

const URL_PATTERN =
  /\b(https?:\/\/[^\s<>"'()\[\]{}]+|www\.[^\s<>"'()\[\]{}]+|(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?:\/[^\s<>"'()\[\]{}]*)?|(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|in|co\.in|org|net|gov\.in|edu\.in|ac\.in|xyz|top|vip|icu|click|tk|ml|ga|cf|gq|site|online|info|link|shop|live|buzz|club|rest|cam|work|support|app|ly|me|io|co|cc|ws|ru|cn|zip|mov)(?:\/[^\s<>"'()\[\]{}]*)?)/gi;

export const KNOWN_SHORTENERS = new Set([
  "bit.ly",
  "tinyurl.com",
  "cutt.ly",
  "t.co",
  "rb.gy",
  "is.gd",
  "shorturl.at",
  "tiny.cc",
  "ow.ly",
  "buff.ly",
  "rebrand.ly",
  "s.id",
  "v.gd",
  "clck.ru",
  "bl.ink",
  "lnkd.in",
  "goo.gl",
  "amzn.to",
  "qr.ae",
  "short.io",
  "t.ly",
  "u.to",
  "x.co",
  "tr.im",
  "db.tt",
  "mcaf.ee",
  "su.pr",
  "zip.net",
  "adf.ly",
  "bc.vc",
  "ouo.io",
  "shrtco.de",
  "dub.sh",
  "urlz.fr",
]);

const SUSPICIOUS_TLDS = new Set([
  "xyz",
  "top",
  "vip",
  "icu",
  "click",
  "tk",
  "ml",
  "ga",
  "cf",
  "gq",
  "buzz",
  "rest",
  "cam",
  "work",
  "support",
  "zip",
  "mov",
  "monster",
  "cyou",
  "cfd",
  "sbs",
  "quest",
  "bond",
  "kim",
  "loan",
  "win",
  "bid",
]);

const TRUSTED_BRAND_DOMAINS: Record<string, string[]> = {
  sbi: ["sbi.co.in", "onlinesbi.sbi", "onlinesbi.com"],
  hdfc: ["hdfcbank.com", "hdfcbank.net"],
  icici: ["icicibank.com"],
  axis: ["axisbank.com", "axisbank.co.in"],
  kotak: ["kotak.com"],
  pnb: ["pnbindia.in", "netpnb.com"],
  bob: ["bankofbaroda.in"],
  canara: ["canarabank.com"],
  paytm: ["paytm.com"],
  phonepe: ["phonepe.com"],
  gpay: ["pay.google.com", "google.com"],
  upi: ["npci.org.in", "bhimupi.org.in"],
  indiapost: ["indiapost.gov.in"],
  epfo: ["epfindia.gov.in"],
  incometax: ["incometax.gov.in", "incometaxindia.gov.in"],
  uidai: ["uidai.gov.in", "myaadhaar.uidai.gov.in"],
  aadhaar: ["uidai.gov.in"],
  parivahan: ["parivahan.gov.in"],
  fastag: ["ihmcl.co.in", "npci.org.in"],
  trai: ["trai.gov.in"],
  bescom: ["bescom.karnataka.gov.in", "bescom.co.in"],
  msedcl: ["mahadiscom.in"],
  jio: ["jio.com"],
  airtel: ["airtel.in"],
  amazon: ["amazon.in", "amazon.com"],
  flipkart: ["flipkart.com"],
};

const PHISHING_KEYWORDS = [
  "kyc",
  "verify",
  "update",
  "login",
  "signin",
  "secure",
  "account",
  "unlock",
  "suspend",
  "blocked",
  "expire",
  "pan",
  "aadhaar",
  "otp",
  "refund",
  "reward",
  "lottery",
  "kbc",
  "bonus",
  "cashback",
  "winner",
  "prize",
  "bill",
  "power",
  "electricity",
  "disconnect",
  "parcel",
  "customs",
  "challan",
  "apk",
  "claim",
  "recharge",
  "job",
  "salary",
  "task",
  "urgent",
];

const DANGEROUS_EXTENSIONS = [".apk", ".exe", ".scr", ".bat", ".cmd", ".msi", ".zip", ".rar"];

const SAFETY_META: Record<
  Verdict,
  {
    label: string;
    color: "green" | "orange" | "red";
    hex: string;
    advice: string;
  }
> = {
  safe: {
    label: "Safe",
    color: "green",
    hex: "#16A34A",
    advice:
      "No major technical risks detected. Still confirm the sender before sharing OTPs, PINs, or personal documents.",
  },
  spam: {
    label: "Suspicious / Spam",
    color: "orange",
    hex: "#EA580C",
    advice:
      "Avoid tapping shortened or unfamiliar links. Open the official bank, courier, or utility app directly instead.",
  },
  phishing: {
    label: "Phishing / Dangerous",
    color: "red",
    hex: "#DC2626",
    advice:
      "Do not open this link or enter bank, UPI, or Aadhaar details. Block the sender and report at cybercrime.gov.in or call 1930.",
  },
};

function cleanTrailingPunctuation(raw: string): string {
  return raw.replace(/[.,;:!?)'"\]>]+$/, "");
}

function isOfficialDomain(host: string, officialList: string[]): boolean {
  return officialList.some((domain) => host === domain || host.endsWith(`.${domain}`));
}

function isIpHost(host: string): boolean {
  const stripped = host.replace(/^\[|\]$/g, "");
  // IPv4 check
  const ipv4Parts = stripped.split(".");
  if (ipv4Parts.length === 4 && ipv4Parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255)) {
    return true;
  }
  // IPv6 check (simplified)
  if (stripped.includes(":") && /^[0-9a-f:]+$/i.test(stripped)) {
    return true;
  }
  return false;
}

export function extractUrls(message: string): string[] {
  if (!message) return [];
  const seen = new Set<string>();
  const results: string[] = [];
  const regex = new RegExp(URL_PATTERN.source, "gi");
  let match: RegExpExecArray | null;
  while ((match = regex.exec(message)) !== null) {
    const candidate = cleanTrailingPunctuation(match[1]);
    if (!candidate) continue;
    const key = candidate.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      results.push(candidate);
    }
  }
  return results;
}

export function analyzeUrl(rawUrl: string): UrlAnalysis {
  const cleaned = cleanTrailingPunctuation(rawUrl.trim());
  const hasExplicitScheme = /^https?:\/\//i.test(cleaned);
  const normalizedUrl = hasExplicitScheme ? cleaned : `http://${cleaned}`;

  let parsed: URL;
  try {
    parsed = new URL(normalizedUrl);
  } catch {
    return {
      originalUrl: cleaned,
      normalizedUrl,
      hostname: cleaned,
      scheme: "http",
      isIpAddress: false,
      isShortener: false,
      spoofedBrand: null,
      riskScore: 65,
      verdict: "phishing",
      indicatorLabel: "Phishing / Dangerous",
      indicatorColor: "red",
      indicatorHex: "#DC2626",
      flags: ["Malformed or obfuscated URL structure."],
      signals: [
        {
          name: "URL Structure",
          status: "danger",
          detail: "Address could not be parsed cleanly and may be intentionally disguised.",
        },
      ],
      advice: SAFETY_META.phishing.advice,
    };
  }

  const scheme = parsed.protocol.replace(":", "").toLowerCase();
  const rawHost = parsed.hostname.toLowerCase().replace(/\.$/, "");
  const pathAndQuery = `${parsed.pathname}${parsed.search}`.toLowerCase();

  let score = 0;
  const flags: string[] = [];
  const signals: UrlCheckSignal[] = [];

  // 1. Raw IP address check
  const isIpAddress = isIpHost(rawHost);
  if (isIpAddress) {
    score += 45;
    flags.push("Uses a raw IP address instead of a real company domain.");
    signals.push({
      name: "Host Type",
      status: "danger",
      detail: `Raw IP address (${rawHost}) instead of a verified domain name.`,
    });
  } else {
    signals.push({
      name: "Host Type",
      status: "pass",
      detail: `Standard domain host (${rawHost}).`,
    });
  }

  // 2. Known URL shortener check
  const isShortener =
    KNOWN_SHORTENERS.has(rawHost) ||
    Array.from(KNOWN_SHORTENERS).some((s) => rawHost.endsWith(`.${s}`));
  if (isShortener) {
    score += 32;
    flags.push(`Uses a URL shortener (${rawHost}) that hides the real destination.`);
    signals.push({
      name: "URL Shortener",
      status: "warning",
      detail: `${rawHost} masks where this link actually takes you.`,
    });
  } else {
    signals.push({
      name: "URL Shortener",
      status: "pass",
      detail: "Direct link (not masked by a known shortener).",
    });
  }

  // 3. Embedded '@' redirect trick
  if (parsed.username || parsed.password || normalizedUrl.slice(0, normalizedUrl.indexOf("/", 8) === -1 ? normalizedUrl.length : normalizedUrl.indexOf("/", 8)).includes("@")) {
    score += 35;
    flags.push("Contains '@' in the URL address to disguise the true destination host.");
    signals.push({
      name: "Redirect Trick (@)",
      status: "danger",
      detail: "Uses '@' syntax to make a fake domain look legitimate.",
    });
  }

  // 4. HTTPS check
  if (hasExplicitScheme && scheme === "http") {
    score += 15;
    flags.push("Uses insecure HTTP instead of encrypted HTTPS.");
    signals.push({
      name: "Connection Security",
      status: "warning",
      detail: "Unencrypted HTTP connection.",
    });
  } else if (scheme === "https") {
    signals.push({
      name: "Connection Security",
      status: "pass",
      detail: "Uses HTTPS (note: scammers can also use HTTPS on fake domains).",
    });
  }

  // 5. Punycode lookalike
  if (rawHost.includes("xn--")) {
    score += 30;
    flags.push("Contains punycode ('xn--'), commonly used for lookalike spoofed domains.");
    signals.push({
      name: "Character Homograph",
      status: "danger",
      detail: "Encoded internationalized characters detected (possible visual clone).",
    });
  }

  // 6. Suspicious TLD
  const tld = rawHost.includes(".") ? rawHost.split(".").pop() || "" : "";
  if (!isIpAddress && SUSPICIOUS_TLDS.has(tld)) {
    score += 24;
    flags.push(`Uses a high-abuse top-level domain (.${tld}) frequently seen in phishing links.`);
    signals.push({
      name: "Domain Ending (TLD)",
      status: "danger",
      detail: `.${tld} domains are commonly abused for temporary scam sites.`,
    });
  } else if (!isIpAddress && tld) {
    signals.push({
      name: "Domain Ending (TLD)",
      status: "pass",
      detail: `Uses .${tld} ending.`,
    });
  }

  // 7. Indian bank / brand impersonation
  let spoofedBrand: string | null = null;
  const compactHost = rawHost.replace(/[-_]/g, "");
  let matchedOfficial = false;
  for (const [brand, officialDomains] of Object.entries(TRUSTED_BRAND_DOMAINS)) {
    if (isOfficialDomain(rawHost, officialDomains)) {
      matchedOfficial = true;
      spoofedBrand = null;
      signals.push({
        name: "Brand Authenticity",
        status: "pass",
        detail: `Matches official ${brand.toUpperCase()} domain.`,
      });
      break;
    }
    if (rawHost.includes(brand) || compactHost.includes(brand)) {
      spoofedBrand = brand.toUpperCase();
      score += 45;
      flags.push(
        `Mentions '${brand.toUpperCase()}' outside official domains (${officialDomains.join(", ")}).`
      );
      signals.push({
        name: "Brand Impersonation",
        status: "danger",
        detail: `Uses '${brand.toUpperCase()}' in an unofficial domain (${rawHost}).`,
      });
      break;
    }
  }

  // 8. Excessive subdomains or hyphens
  const labels = rawHost.split(".").filter(Boolean);
  if (!isIpAddress && labels.length >= 4) {
    score += 18;
    flags.push("Uses an unusually high number of subdomains to mimic trusted portals.");
    signals.push({
      name: "Subdomain Depth",
      status: "warning",
      detail: `${labels.length} domain levels detected.`,
    });
  }
  const hyphenCount = (rawHost.match(/-/g) || []).length;
  if (hyphenCount >= 2) {
    score += 14;
    flags.push("Domain contains multiple hyphens, a common pattern in spoofed pages.");
    signals.push({
      name: "Hyphen Pattern",
      status: "warning",
      detail: `${hyphenCount} hyphens inside hostname.`,
    });
  }

  // 9. Unusual port
  if (parsed.port && parsed.port !== "80" && parsed.port !== "443") {
    score += 20;
    flags.push(`Uses an unusual port (:${parsed.port}).`);
    signals.push({
      name: "Port Number",
      status: "warning",
      detail: `Non-standard port :${parsed.port}.`,
    });
  }

  // 10. Lure keywords
  const hay = `${rawHost} ${pathAndQuery}`;
  const matchedKeywords = PHISHING_KEYWORDS.filter((kw) =>
    new RegExp(`(?:^|[^a-z])${kw}(?:[^a-z]|$)`, "i").test(hay)
  );
  if (matchedKeywords.length > 0) {
    score += Math.min(28, 10 + 6 * matchedKeywords.length);
    flags.push(`Contains urgency/lure keywords: ${matchedKeywords.slice(0, 5).join(", ")}.`);
    signals.push({
      name: "Urgency Keywords",
      status: matchedKeywords.length >= 2 ? "danger" : "warning",
      detail: `Found: ${matchedKeywords.slice(0, 5).join(", ")}.`,
    });
  }

  // 11. Dangerous direct file download
  const cleanPath = parsed.pathname.toLowerCase();
  const badExt = DANGEROUS_EXTENSIONS.find((ext) => cleanPath.endsWith(ext));
  if (badExt) {
    score += badExt === ".apk" ? 38 : 30;
    flags.push(
      `Links directly to a downloadable ${badExt} file (high malware risk on Android).`
    );
    signals.push({
      name: "File Download",
      status: "danger",
      detail: `Direct ${badExt} download link detected.`,
    });
  }

  if (matchedOfficial && scheme === "https" && flags.length === 0) {
    score = 0;
  }

  const riskScore = Math.max(0, Math.min(100, score));
  const verdict: Verdict = riskScore >= 60 ? "phishing" : riskScore >= 25 ? "spam" : "safe";
  const meta = SAFETY_META[verdict];

  return {
    originalUrl: cleaned,
    normalizedUrl,
    hostname: rawHost,
    scheme,
    isIpAddress,
    isShortener,
    spoofedBrand,
    riskScore,
    verdict,
    indicatorLabel: meta.label,
    indicatorColor: meta.color,
    indicatorHex: meta.hex,
    flags,
    signals,
    advice: meta.advice,
  };
}

export function analyzeMessageUrls(message: string): UrlAnalysis[] {
  return extractUrls(message).map(analyzeUrl);
}

export function getVerdictStyles(verdict: Verdict) {
  if (verdict === "phishing") {
    return {
      label: "Phishing Risk",
      shortLabel: "Phishing",
      colorName: "red",
      textClass: "text-red-700 dark:text-red-400",
      subtleBg: "bg-red-50 dark:bg-red-950/40",
      borderClass: "border-red-200 dark:border-red-900/70",
      barClass: "bg-red-600 dark:bg-red-500",
      ringStroke: "#DC2626",
    };
  }
  if (verdict === "spam") {
    return {
      label: "Likely Spam",
      shortLabel: "Spam",
      colorName: "orange",
      textClass: "text-orange-700 dark:text-orange-400",
      subtleBg: "bg-orange-50 dark:bg-orange-950/40",
      borderClass: "border-orange-200 dark:border-orange-900/70",
      barClass: "bg-orange-600 dark:bg-orange-500",
      ringStroke: "#EA580C",
    };
  }
  return {
    label: "Looks Safe",
    shortLabel: "Safe",
    colorName: "green",
    textClass: "text-emerald-700 dark:text-emerald-400",
    subtleBg: "bg-emerald-50 dark:bg-emerald-950/40",
    borderClass: "border-emerald-200 dark:border-emerald-900/70",
    barClass: "bg-emerald-600 dark:bg-emerald-500",
    ringStroke: "#16A34A",
  };
}
