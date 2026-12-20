"""
SpamShield AI — Python URL Risk Analyzer
Zero-dependency Python 3 module that extracts URLs from SMS, WhatsApp,
or email messages, inspects them for suspicious domains, raw IP addresses,
and known URL shorteners, and assigns a 0-100 risk score with color-coded
safety indicators (Green Safe, Orange Spam/Suspicious, Red Phishing/Dangerous).
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional
from urllib.parse import urlparse


# Regex extracts http(s):// links, www.* links, and bare suspicious domains/IPs
URL_PATTERN = re.compile(
    r"""(?xi)
    \b(
        https?://[^\s<>"'()\[\]{}]+
        |
        www\.[^\s<>"'()\[\]{}]+
        |
        (?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?:/[^\s<>"'()\[\]{}]*)?
        |
        (?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+
        (?:com|in|co\.in|org|net|gov\.in|edu\.in|ac\.in|xyz|top|vip|icu|click|
           tk|ml|ga|cf|gq|site|online|info|link|shop|live|buzz|club|rest|cam|
           work|support|app|ly|me|io|co|cc|ws|ru|cn|zip|mov)
        (?:/[^\s<>"'()\[\]{}]*)?
    )
    """
)

# Well-known URL shorteners frequently abused in Indian SMS / WhatsApp scams
KNOWN_SHORTENERS = {
    "bit.ly", "tinyurl.com", "cutt.ly", "t.co", "rb.gy", "is.gd", "shorturl.at",
    "tiny.cc", "ow.ly", "buff.ly", "rebrand.ly", "s.id", "v.gd", "clck.ru",
    "bl.ink", "lnkd.in", "goo.gl", "amzn.to", "qr.ae", "short.io", "t.ly",
    "u.to", "x.co", "tr.im", "db.tt", "mcaf.ee", "su.pr", "zip.net", "adf.ly",
    "bc.vc", "ouo.io", "shrtco.de", "dub.sh", "urlz.fr",
}

# High-abuse / low-trust top-level domains common in phishing campaigns
SUSPICIOUS_TLDS = {
    "xyz", "top", "vip", "icu", "click", "tk", "ml", "ga", "cf", "gq",
    "buzz", "rest", "cam", "work", "support", "zip", "mov", "monster",
    "cyou", "cfd", "sbs", "quest", "bond", "kim", "loan", "win", "bid",
}

# Trusted Indian banks, payment apps, telecoms, and government portals
TRUSTED_BRAND_DOMAINS: Dict[str, List[str]] = {
    "sbi": ["sbi.co.in", "onlinesbi.sbi", "onlinesbi.com"],
    "hdfc": ["hdfcbank.com", "hdfcbank.net"],
    "icici": ["icicibank.com"],
    "axis": ["axisbank.com", "axisbank.co.in"],
    "kotak": ["kotak.com"],
    "pnb": ["pnbindia.in", "netpnb.com"],
    "bob": ["bankofbaroda.in"],
    "canara": ["canarabank.com"],
    "paytm": ["paytm.com"],
    "phonepe": ["phonepe.com"],
    "gpay": ["pay.google.com", "google.com"],
    "upi": ["npci.org.in", "bhimupi.org.in"],
    "indiapost": ["indiapost.gov.in"],
    "epfo": ["epfindia.gov.in"],
    "incometax": ["incometax.gov.in", "incometaxindia.gov.in"],
    "uidai": ["uidai.gov.in", "myaadhaar.uidai.gov.in"],
    "aadhaar": ["uidai.gov.in"],
    "parivahan": ["parivahan.gov.in"],
    "fastag": ["ihmcl.co.in", "npci.org.in"],
    "trai": ["trai.gov.in"],
    "bescom": ["bescom.karnataka.gov.in", "bescom.co.in"],
    "msedcl": ["mahadiscom.in"],
    "jio": ["jio.com"],
    "airtel": ["airtel.in"],
    "amazon": ["amazon.in", "amazon.com"],
    "flipkart": ["flipkart.com"],
}

# High-risk lure words inside domains or paths
PHISHING_KEYWORDS = {
    "kyc", "verify", "update", "login", "signin", "secure", "account", "unlock",
    "suspend", "blocked", "expire", "pan", "aadhaar", "otp", "refund", "reward",
    "lottery", "kbc", "bonus", "cashback", "winner", "prize", "bill", "power",
    "electricity", "disconnect", "parcel", "customs", "challan", "apk", "claim",
    "recharge", "job", "salary", "task", "urgent",
}

DANGEROUS_EXTENSIONS = (".apk", ".exe", ".scr", ".bat", ".cmd", ".msi", ".zip", ".rar")

# Color-coded safety indicators
ANSI_RESET = "\033[0m"
SAFETY_LEVELS = {
    "safe": {
        "label": "SAFE",
        "color_name": "green",
        "hex": "#16A34A",
        "ansi": "\033[92m",
        "advice": "No major technical risks detected, though still verify the sender before sharing OTPs or PINs.",
    },
    "spam": {
        "label": "SUSPICIOUS / SPAM",
        "color_name": "orange",
        "hex": "#EA580C",
        "ansi": "\033[93m",
        "advice": "Avoid tapping shortened or unfamiliar links. Check directly inside the official app or website.",
    },
    "phishing": {
        "label": "PHISHING / DANGEROUS",
        "color_name": "red",
        "hex": "#DC2626",
        "ansi": "\033[91m",
        "advice": "Do NOT open this link or enter bank/UPI details. Block the sender and report at cybercrime.gov.in or call 1930.",
    },
}


@dataclass
class UrlCheckResult:
    original_url: str
    normalized_url: str
    hostname: str
    scheme: str
    is_ip_address: bool
    is_shortener: bool
    spoofed_brand: Optional[str]
    risk_score: int
    verdict: str
    indicator_label: str
    indicator_color: str
    indicator_hex: str
    ansi_color: str
    flags: List[str] = field(default_factory=list)
    advice: str = ""

    def to_dict(self) -> dict:
        return asdict(self)

    def format_terminal(self) -> str:
        badge = f"{self.ansi_color}[{self.indicator_label} · {self.risk_score}/100]{ANSI_RESET}"
        lines = [
            f"{badge} {self.original_url}",
            f"  Host: {self.hostname or 'unknown'} | Color: {self.indicator_color} ({self.indicator_hex})",
        ]
        if self.flags:
            lines.append("  Red flags:")
            for flag in self.flags:
                lines.append(f"    - {flag}")
        lines.append(f"  Advice: {self.advice}")
        return "\n".join(lines)


def _clean_trailing_punctuation(raw: str) -> str:
    return raw.rstrip(".,;:!?)'\"]>")


def extract_urls(message: str) -> List[str]:
    """Extract unique URLs from an SMS, WhatsApp, or email message."""
    if not message:
        return []
    seen = set()
    results: List[str] = []
    for match in URL_PATTERN.finditer(message):
        candidate = _clean_trailing_punctuation(match.group(1))
        if not candidate:
            continue
        key = candidate.lower()
        if key not in seen:
            seen.add(key)
            results.append(candidate)
    return results


def _is_official_domain(host: str, official_list: List[str]) -> bool:
    return any(host == d or host.endswith("." + d) for d in official_list)


def _is_ip_host(host: str) -> bool:
    stripped = host.strip("[]")
    try:
        ipaddress.ip_address(stripped)
        return True
    except ValueError:
        return False


def analyze_url(raw_url: str) -> UrlCheckResult:
    """Analyze a single URL and assign a 0-100 risk score and color indicator."""
    cleaned = _clean_trailing_punctuation(raw_url.strip())
    normalized = cleaned if re.match(r"^https?://", cleaned, re.I) else f"http://{cleaned}"
    parsed = urlparse(normalized)

    scheme = (parsed.scheme or "http").lower()
    raw_host = (parsed.hostname or "").lower().rstrip(".")
    path_and_query = f"{parsed.path or ''}?{parsed.query or ''}".lower()
    explicit_scheme = bool(re.match(r"^https?://", cleaned, re.I))

    score = 0
    flags: List[str] = []

    # 1. Raw IP address check
    is_ip = _is_ip_host(raw_host)
    if is_ip:
        score += 45
        flags.append("Uses a raw IP address instead of a real company domain.")

    # 2. Known URL shortener check
    is_shortener = raw_host in KNOWN_SHORTENERS or any(
        raw_host.endswith("." + s) for s in KNOWN_SHORTENERS
    )
    if is_shortener:
        score += 32
        flags.append(f"Uses a URL shortener ({raw_host}) that hides the real destination.")

    # 3. Embedded '@' credential/redirect trick
    if "@" in parsed.netloc:
        score += 35
        flags.append("Contains '@' in the URL address to disguise the true destination host.")

    # 4. Insecure HTTP check
    if explicit_scheme and scheme == "http":
        score += 15
        flags.append("Uses insecure HTTP instead of encrypted HTTPS.")

    # 5. Punycode / lookalike internationalized domain
    if "xn--" in raw_host:
        score += 30
        flags.append("Contains punycode ('xn--'), commonly used for lookalike spoofed domains.")

    # 6. Suspicious TLD check
    tld = raw_host.rsplit(".", 1)[-1] if "." in raw_host else ""
    if not is_ip and tld in SUSPICIOUS_TLDS:
        score += 24
        flags.append(f"Uses a high-abuse top-level domain (.{tld}) frequently seen in phishing links.")

    # 7. Indian bank / brand impersonation check
    spoofed_brand: Optional[str] = None
    compact_host = re.sub(r"[-_]", "", raw_host)
    for brand, official_domains in TRUSTED_BRAND_DOMAINS.items():
        if _is_official_domain(raw_host, official_domains):
            spoofed_brand = None
            break
        if brand in raw_host or brand in compact_host:
            spoofed_brand = brand.upper()
            score += 45
            flags.append(
                f"Mentions '{brand.upper()}' outside official domains ({', '.join(official_domains)})."
            )
            break

    # 8. Excessive subdomains or hyphens
    labels = [part for part in raw_host.split(".") if part]
    if not is_ip and len(labels) >= 4:
        score += 18
        flags.append("Uses an unusually high number of subdomains to mimic trusted portals.")
    if raw_host.count("-") >= 2:
        score += 14
        flags.append("Domain contains multiple hyphens, a common pattern in spoofed pages.")

    # 9. Non-standard port
    if parsed.port and parsed.port not in (80, 443):
        score += 20
        flags.append(f"Uses an unusual port (:{parsed.port}).")

    # 10. High-risk lure keywords in domain or path
    matched_keywords = sorted(
        {
            kw
            for kw in PHISHING_KEYWORDS
            if re.search(rf"(?:^|[^a-z]){re.escape(kw)}(?:[^a-z]|$)", f"{raw_host} {path_and_query}")
        }
    )
    if matched_keywords:
        keyword_penalty = min(28, 10 + 6 * len(matched_keywords))
        score += keyword_penalty
        flags.append(f"Contains urgency/lure keywords: {', '.join(matched_keywords[:5])}.")

    # 11. Direct APK / executable download
    clean_path = (parsed.path or "").lower()
    if clean_path.endswith(DANGEROUS_EXTENSIONS):
        ext = clean_path.rsplit(".", 1)[-1]
        score += 38 if ext == "apk" else 30
        flags.append(f"Links directly to a downloadable .{ext} file (high malware risk on Android).")

    # Bonus reduction only when clearly official domain + HTTPS + no risky flags
    official_match = any(
        _is_official_domain(raw_host, domains) for domains in TRUSTED_BRAND_DOMAINS.values()
    )
    if official_match and scheme == "https" and not flags:
        score = 0

    risk_score = max(0, min(100, score))

    if risk_score >= 60:
        verdict = "phishing"
    elif risk_score >= 25:
        verdict = "spam"
    else:
        verdict = "safe"

    meta = SAFETY_LEVELS[verdict]
    return UrlCheckResult(
        original_url=cleaned,
        normalized_url=normalized,
        hostname=raw_host,
        scheme=scheme,
        is_ip_address=is_ip,
        is_shortener=is_shortener,
        spoofed_brand=spoofed_brand,
        risk_score=risk_score,
        verdict=verdict,
        indicator_label=meta["label"],
        indicator_color=meta["color_name"],
        indicator_hex=meta["hex"],
        ansi_color=meta["ansi"],
        flags=flags,
        advice=meta["advice"],
    )


def analyze_message_urls(message: str) -> dict:
    """
    Main entry point: extracts all URLs from a message, analyzes each one,
    and returns an overall risk score plus color-coded safety indicators.
    """
    urls = extract_urls(message)
    results = [analyze_url(url) for url in urls]

    if not results:
        safe_meta = SAFETY_LEVELS["safe"]
        return {
            "url_count": 0,
            "overall_risk_score": 0,
            "overall_verdict": "safe",
            "indicator_label": "NO LINKS FOUND",
            "indicator_color": safe_meta["color_name"],
            "indicator_hex": safe_meta["hex"],
            "results": [],
        }

    highest = max(results, key=lambda r: r.risk_score)
    return {
        "url_count": len(results),
        "overall_risk_score": highest.risk_score,
        "overall_verdict": highest.verdict,
        "indicator_label": highest.indicator_label,
        "indicator_color": highest.indicator_color,
        "indicator_hex": highest.indicator_hex,
        "results": [r.to_dict() for r in results],
    }


if __name__ == "__main__":
    samples = [
        "Dear customer, your SBI YONO KYC expires today. Update at http://sbi-kyc-update.xyz/verify immediately.",
        "Electricity power will be disconnected tonight. Pay bill: https://bit.ly/3xPayBill or visit http://198.51.100.42/ebill.apk",
        "Your OTP for Rs. 1,250 transaction on HDFC Bank is 482910. Learn safety at https://www.hdfcbank.com",
    ]
    for idx, msg in enumerate(samples, start=1):
        print(f"\n=== Sample {idx} ===")
        report = analyze_message_urls(msg)
        color = SAFETY_LEVELS[report["overall_verdict"]]["ansi"]
        print(
            f"Overall: {color}{report['indicator_label']} ({report['overall_risk_score']}/100){ANSI_RESET} "
            f"| URLs found: {report['url_count']}"
        )
        for item in report["results"]:
            print(analyze_url(item["original_url"]).format_terminal())
