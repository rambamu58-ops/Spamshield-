package com.spamshield.ai

import java.net.URI
import java.util.Locale

enum class Verdict(val label: String, val colorHex: String) {
    SAFE("SAFE", "#16A34A"),
    SPAM("SPAM / SUSPICIOUS", "#EA580C"),
    PHISHING("PHISHING / DANGEROUS", "#DC2626")
}

data class ScanReport(
    val verdict: Verdict,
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
        Regex("""\b(share|send|bhejo|batao)\b.{0,20}\b(otp|upi\s*pin|mpin|cvv|password)\b""", RegexOption.IGNORE_CASE) to
            Pair(60, "Asks for OTP, PIN, or CVV"),
        Regex("""\b(scan\s*qr|enter\s*(upi\s*)?pin\s*to\s*receive|pin\s*daalo\s*paisa)\b""", RegexOption.IGNORE_CASE) to
            Pair(52, "UPI QR / PIN receive-money trap"),
        Regex("""\b(sim|trai)\b.{0,40}\b(block|deactivate|band|24\s*(hr|hour|ghante))\b""", RegexOption.IGNORE_CASE) to
            Pair(46, "Fake SIM/TRAI deactivation threat"),
        Regex("""\b(reward\s*points?|income\s*tax|itr|tax\s*refund)\b.{0,35}\b(expire|redeem|claim|click|link)\b""", RegexOption.IGNORE_CASE) to
            Pair(44, "Fake reward point / tax refund lure")
    )

    private val spamPatterns = listOf(
        Regex("""\b(earn|kamaye|ghar\s*baithe|work\s*from\s*home|part.?time|youtube\s*like|telegram|daily\s*task)\b""", RegexOption.IGNORE_CASE) to
            Pair(36, "Part-time job / task lure"),
        Regex("""\b(stock\s*tips?|share\s*market|paisa\s*double|crypto|usdt|trading\s*group)\b""", RegexOption.IGNORE_CASE) to
            Pair(40, "Investment / trading group spam"),
        Regex("""\b(pre.?approved|personal\s*loan|instant\s*loan|free\s*recharge|reply\s*yes)\b""", RegexOption.IGNORE_CASE) to
            Pair(32, "Unsolicited loan or recharge promo"),
        Regex("""\b(congratulations|lottery|kbc|prize|winner|jackpot|crore)\b""", RegexOption.IGNORE_CASE) to
            Pair(42, "Lottery or prize winning claim")
    )

    fun analyze(sender: String, body: String, channel: String): ScanReport {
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
        for ((pattern, info) in spamPatterns) {
            if (pattern.containsMatchIn(text)) {
                score += info.first
                reasons += info.second
            }
        }

        // 3. Sender checks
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

        // 4. Legitimate OTP reminder adjustment
        val safeOtpReminder = Regex("""\b(do\s+not\s+share|never\s+share|kisi\s+ko\s+mat\s+bata)\b.{0,28}\botp\b""", RegexOption.IGNORE_CASE)
            .containsMatchIn(text)
        if (safeOtpReminder && score < 35) {
            score = (score - 25).coerceAtLeast(0)
        }

        val finalScore = score.coerceIn(0, 100)
        val verdict = when {
            finalScore >= 60 -> Verdict.PHISHING
            finalScore >= 25 -> Verdict.SPAM
            else -> Verdict.SAFE
        }

        val spoken = when (verdict) {
            Verdict.PHISHING -> "Khatra! $channel par phishing message aaya hai. Link mat kholo aur OTP share mat karo."
            Verdict.SPAM -> "Savdhaan! $channel par spam message aaya hai. Anjaan link par click mat karo."
            Verdict.SAFE -> "$channel message safe lag raha hai."
        }

        return ScanReport(
            verdict = verdict,
            riskScore = finalScore,
            sender = cleanSender.ifBlank { "Unknown" },
            channel = channel,
            reasons = reasons.distinct().take(3),
            spokenAlert = spoken
        )
    }
}
