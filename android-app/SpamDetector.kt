package com.spamshield.ai

import java.net.URI
import java.util.Locale

enum class Verdict(val label: String, val colorHex: String) {
    SAFE("SAFE", "#16A34A"),
    SPAM("SPAM / SUSPICIOUS", "#EA580C"),
    PHISHING("PHISHING / DANGEROUS", "#DC2626")
}

enum class CallerTag(val label: String) {
    COMPANY_BANK("Company / Bank"),
    PROMOTION("Promotion"),
    SPAM("Spam"),
    PHISHING("Scam / Phishing"),
    SAFE("Safe")
}

data class ScanReport(
    val verdict: Verdict,
    val callerTag: CallerTag,
    val riskScore: Int,
    val sender: String,
    val channel: String,
    val reasons: List<String>,
    val spokenAlert: String
)

object SpamDetector {

    private val urlRegex = Regex(
        """(?i)\b(https?://[^\s<>"')\]}]+|www\.[^\s<>"')\]}]+|(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?:/[^\s<>"')\]}]*)?|(?:[a-z0-9-]+\.)+(?:com|in|co\.in|org|net|gov\.in|xyz|top|vip|icu|click|tk|ml|ga|cf|gq|site|online|info|link|shop|live|buzz|ly|me|io)(?:/[^\s<>"')\]}]*)?)"""
    )

    private val shorteners = setOf(
        "bit.ly", "tinyurl.com", "cutt.ly", "t.co", "rb.gy", "is.gd",
        "shorturl.at", "tiny.cc", "ow.ly", "rebrand.ly", "s.id", "v.gd", "goo.gl"
    )

    private val suspiciousTlds = setOf(
        "xyz", "top", "vip", "icu", "click", "tk", "ml", "ga", "cf", "gq",
        "buzz", "rest", "cam", "work", "support", "zip", "mov", "cyou", "sbs"
    )

    private val officialDomains = mapOf(
        "sbi" to listOf("sbi.co.in", "onlinesbi.sbi", "onlinesbi.com"),
        "hdfc" to listOf("hdfcbank.com", "hdfcbank.net"),
        "icici" to listOf("icicibank.com"),
        "axis" to listOf("axisbank.com", "axisbank.co.in"),
        "paytm" to listOf("paytm.com"),
        "phonepe" to listOf("phonepe.com"),
        "indiapost" to listOf("indiapost.gov.in"),
        "uidai" to listOf("uidai.gov.in"),
        "incometax" to listOf("incometax.gov.in"),
        "parivahan" to listOf("parivahan.gov.in"),
        "bescom" to listOf("bescom.karnataka.gov.in", "bescom.co.in"),
        "msedcl" to listOf("mahadiscom.in")
    )

    private val highRiskPatterns = listOf(
        Regex("""\b(kyc|pan|aadha?ar)\b.{0,35}\b(expire|suspend|block|update|pending|band)\b""", RegexOption.IGNORE_CASE) to
            Pair(46, "Urgent KYC/PAN/Aadhaar blocking threat"),
        Regex("""\b(electricity|power|bijli|bescom|msedcl|bses)\b.{0,45}\b(disconnect|cut|kat|tonight|9:?30)\b""", RegexOption.IGNORE_CASE) to
            Pair(48, "Electricity disconnection threat"),
        Regex("""\b(digital\s*arrest|cbi|ncb|customs|fedex|money\s*laundering|warrant)\b""", RegexOption.IGNORE_CASE) to
            Pair(58, "Digital arrest / fake authority scam"),
        Regex("""\.(apk|exe|scr|bat|msi)\b""", RegexOption.IGNORE_CASE) to
            Pair(55, "Direct APK / risky file download"),
        Regex("""\b(wedding|sha?di|pm\s*kisan|yojana|e-?challan|rto)\b.{0,45}\b(apk|download|install|click|link|fine)\b""", RegexOption.IGNORE_CASE) to
            Pair(48, "APK / e-challan / fake yojana lure"),
        Regex("""\b(scan\s*qr|enter\s*(upi\s*)?pin\s*to\s*receive|pin\s*daalo\s*paisa)\b""", RegexOption.IGNORE_CASE) to
            Pair(52, "UPI QR / PIN receive-money trap"),
        Regex("""\b(sim|trai)\b.{0,40}\b(block|deactivate|band|24\s*(hr|hour|ghante))\b""", RegexOption.IGNORE_CASE) to
            Pair(46, "Fake SIM/TRAI deactivation threat"),
        Regex("""\b(reward\s*points?|income\s*tax|itr|tax\s*refund)\b.{0,35}\b(expire|redeem|claim|click|link)\b""", RegexOption.IGNORE_CASE) to
            Pair(44, "Fake reward point / tax refund lure"),
        Regex("""\b(drive\.google\.com|mediafire\.com|mega\.nz|dropbox\.com|wetransfer\.com|anonfiles|gofile\.io|t\.me)\b""", RegexOption.IGNORE_CASE) to
            Pair(38, "Suspicious external file-download link (Drive/cloud host)"),
        Regex("""\.(zip|rar|7z|docm|xlsm|html?)\b""", RegexOption.IGNORE_CASE) to
            Pair(42, "Risky archive or macro-enabled file extension"),
        Regex("""\b(file|document|photo|card|video|pdf|invoice|bill|list|statement)\b.{0,35}\b(bheja|bhej\s*raha|bhej\s*rahi|download|install|open\s*karo|kholo|dekh\s*lo)\b""", RegexOption.IGNORE_CASE) to
            Pair(34, "Pushes you to download or open an unsolicited file")
    )

    private val spamPatterns = listOf(
        Regex("""\b(earn|kamaye|ghar\s*baithe|work\s*from\s*home|part.?time|youtube\s*like|telegram|daily\s*task)\b""", RegexOption.IGNORE_CASE) to
            Pair(36, "Part-time job / task lure"),
        Regex("""\b(stock\s*tips?|share\s*market|paisa\s*double|crypto|usdt|trading\s*group)\b""", RegexOption.IGNORE_CASE) to
            Pair(40, "Investment / trading group spam"),
        Regex("""\b(congratulations|lottery|kbc|prize|winner|jackpot|crore)\b""", RegexOption.IGNORE_CASE) to
            Pair(42, "Lottery or prize winning claim")
    )

    private val dltHeaderRegex = Regex("""^[A-Z]{2}-([A-Z0-9]{4,9})(?:-([PTSG]))?$""", RegexOption.IGNORE_CASE)
    private val knownCompanyRegex = Regex(
        """(HDFC|SBI|ICICI|AXIS|KOTAK|PNB|BOB|INDUS|PAYTM|PHNPE|GPAY|SWIGGY|ZOMATO|AMAZON|AMZN|FLPKRT|AIRTEL|JIO|VODA|BSNL|UBER|OLA|IRCTC|INDPST|UIDAI|EPFO|MYNTRA|MEESHO|BLUDRT|DLHVRY)""",
        RegexOption.IGNORE_CASE
    )
    private val promoKeywordRegex = Regex(
        """\b(flat\s*\d+\s*%|up\s*to\s*\d+\s*%\s*off|discount|coupon|promo\s*code|mega\s*sale|festive\s*offer|limited\s*(time|period|festive)\s*offer|t&c\s*apply|reply\s*stop|unsubscribe|opt\s*out|pre.?approved|personal\s*loan|instant\s*loan|free\s*recharge|special\s*offer|reply\s*yes)\b""",
        RegexOption.IGNORE_CASE
    )
    private val companyAlertRegex = Regex(
        """\b(otp\s+for|debited|credited|avl\s*bal|available\s*balance|order\s+(confirmed|shipped|delivered)|out\s+for\s+delivery|bill\s+generated|statement\s+ready)\b""",
        RegexOption.IGNORE_CASE
    )

    fun analyze(
        sender: String,
        body: String,
        channel: String,
        learnedTag: CallerTag? = null,
        learnedCount: Int = 0
    ): ScanReport {
        val cleanSender = sender.trim()
        val text = body.trim()
        var score = 0
        val reasons = mutableListOf<String>()

        // 1. Inspect extracted URLs
        val urls = urlRegex.findAll(text).map { it.value.trimEnd('.', ',', ';', '!', ')', ']') }.distinct().toList()
        for (raw in urls) {
            val normalized = if (raw.startsWith("http://", true) || raw.startsWith("https://", true)) raw else "http://$raw"
            val host = try {
                (URI(normalized).host ?: "").lowercase(Locale.ROOT).trimEnd('.')
            } catch (_: Exception) {
                ""
            }
            if (host.matches(Regex("""^(\d{1,3}\.){3}\d{1,3}$"""))) {
                score += 45
                reasons += "Raw IP address link ($host)"
            }
            if (shorteners.any { host == it || host.endsWith(".$it") }) {
                score += 32
                reasons += "Shortened URL hides destination ($host)"
            }
            val tld = host.substringAfterLast('.', "")
            if (tld in suspiciousTlds) {
                score += 24
                reasons += "Suspicious domain ending (.$tld)"
            }
            if (host.contains("xn--")) {
                score += 30
                reasons += "Punycode lookalike domain"
            }
            for ((brand, legitList) in officialDomains) {
                val isLegit = legitList.any { host == it || host.endsWith(".$it") }
                if (!isLegit && host.replace("-", "").contains(brand)) {
                    score += 45
                    reasons += "Fake ${brand.uppercase(Locale.ROOT)} domain ($host)"
                    break
                }
            }
            if (raw.lowercase(Locale.ROOT).endsWith(".apk")) {
                score += 40
                reasons += "Direct Android .apk download link"
            }
        }

        // 2. Match high-risk Indian & Hinglish scam rules
        for ((pattern, info) in highRiskPatterns) {
            if (pattern.containsMatchIn(text)) {
                score += info.first
                reasons += info.second
            }
        }
        // Check for actual OTP/PIN/CVV requests while ignoring safety warnings like "Do NOT share this OTP"
        val negatedSafetyWarning = Regex(
            """\b(do\s+not|don'?t|never|avoid|please\s+do\s+not|please\s+don'?t)\s+(ever\s+)?(share|send|disclose|give|tell)\b.{0,30}\b(otp|upi\s*pin|mpin|cvv|password)\b|\b(otp|upi\s*pin|mpin|cvv)\b.{0,25}\b(kisi\s+ko\s+)?(mat\s+bata\w*|mat\s+bhej\w*|share\s+na\s+kar\w*)""",
            RegexOption.IGNORE_CASE
        )
        val textWithoutSafeWarnings = negatedSafetyWarning.replace(text, " ")
        val asksForSecret = Regex(
            """\b(share|send|tell|give|bhejo|batao|bata\s*do)\b.{0,20}\b(otp|upi\s*pin|mpin|cvv|password)\b|\b(otp|upi\s*pin|mpin|cvv)\b.{0,18}\b(bhejo|batao|bata\s*do)\b""",
            RegexOption.IGNORE_CASE
        )
        if (asksForSecret.containsMatchIn(textWithoutSafeWarnings)) {
            score += 60
            reasons += "Asks for OTP, PIN, or CVV"
        }
        for ((pattern, info) in spamPatterns) {
            if (pattern.containsMatchIn(text)) {
                score += info.first
                reasons += info.second
            }
        }

        // 3. Sender & DLT header checks (Truecaller-style)
        if (cleanSender.startsWith("+") && !cleanSender.startsWith("+91")) {
            score += 22
            reasons += "Foreign sender number ($cleanSender)"
        }
        val mentionsBank = Regex("""\b(sbi|hdfc|icici|axis|paytm|phonepe|bescom|msedcl|trai|uidai|india\s*post)\b""", RegexOption.IGNORE_CASE)
            .containsMatchIn(text)
        val personalMobile = Regex("""^(?:\+?91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}$""").matches(cleanSender)
        if (mentionsBank && personalMobile) {
            score += 34
            reasons += "Personal mobile claiming to be an official institution"
        }

        val dltMatch = dltHeaderRegex.matchEntire(cleanSender)
        val dltSuffix = dltMatch?.groupValues?.getOrNull(2)?.uppercase(Locale.ROOT) ?: ""
        val isKnownCompany = dltMatch != null && knownCompanyRegex.containsMatchIn(dltMatch.groupValues[1])
        val isPromoHeader = dltSuffix == "P"
        val hasPromoWords = promoKeywordRegex.containsMatchIn(text)
        val isCompanyText = companyAlertRegex.containsMatchIn(text)

        if ((isPromoHeader || hasPromoWords) && score < 60) {
            score = score.coerceAtLeast(32)
            reasons += if (isPromoHeader) "Promotional DLT header ($cleanSender)" else "Promotional / marketing offer message"
        }

        // 4. Legitimate OTP reminder adjustment
        val safeOtpReminder = Regex("""\b(do\s+not\s+share|never\s+share|kisi\s+ko\s+mat\s+bata)\b.{0,28}\botp\b""", RegexOption.IGNORE_CASE)
            .containsMatchIn(text)
        if (safeOtpReminder && score < 35) {
            score = (score - 25).coerceAtLeast(0)
        }

        // 5. Factor in learned sender memory (never downgrade a phishing detection)
        if (learnedTag != null && score < 60) {
            when (learnedTag) {
                CallerTag.PHISHING -> {
                    score = score.coerceAtLeast(75)
                    reasons.add(0, "Learned scam sender (seen ${learnedCount}x before)")
                }
                CallerTag.SPAM -> {
                    score = score.coerceAtLeast(42)
                    reasons.add(0, "Learned spam sender (seen ${learnedCount}x before)")
                }
                CallerTag.PROMOTION -> {
                    score = score.coerceAtLeast(32)
                    reasons.add(0, "Learned promo sender (seen ${learnedCount}x before)")
                }
                else -> {}
            }
        }

        val finalScore = score.coerceIn(0, 100)
        val verdict = when {
            finalScore >= 60 -> Verdict.PHISHING
            finalScore >= 25 -> Verdict.SPAM
            else -> Verdict.SAFE
        }

        val callerTag = when {
            verdict == Verdict.PHISHING -> CallerTag.PHISHING
            isPromoHeader || (hasPromoWords && verdict == Verdict.SPAM) || learnedTag == CallerTag.PROMOTION -> CallerTag.PROMOTION
            verdict == Verdict.SPAM -> CallerTag.SPAM
            isKnownCompany || dltSuffix in setOf("S", "T", "G") || (isCompanyText && !personalMobile) || learnedTag == CallerTag.COMPANY_BANK -> CallerTag.COMPANY_BANK
            else -> CallerTag.SAFE
        }

        if (callerTag == CallerTag.COMPANY_BANK && reasons.isEmpty()) {
            reasons += "Official company/bank service header ($cleanSender)"
        }

        val spoken = when (callerTag) {
            CallerTag.PHISHING -> "Khatra! $channel par phishing scam message aaya hai. Link mat kholo aur OTP share mat karo."
            CallerTag.PROMOTION -> "Dhyan dein! $channel par company ka promotional offer message aaya hai."
            CallerTag.SPAM -> "Savdhaan! $channel par spam message aaya hai. Anjaan link par click mat karo."
            CallerTag.COMPANY_BANK -> "$channel par company ya bank ka normal alert aaya hai. OTP kisi ko mat batana."
            CallerTag.SAFE -> "$channel message safe lag raha hai."
        }

        return ScanReport(
            verdict = verdict,
            callerTag = callerTag,
            riskScore = finalScore,
            sender = cleanSender.ifBlank { "Unknown" },
            channel = channel,
            reasons = reasons.distinct().take(3),
            spokenAlert = spoken
        )
    }
}
