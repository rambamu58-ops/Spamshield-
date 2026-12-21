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
    val spokenAlert: String,
    val extractedUrls: List<String> = emptyList(),
    val messageType: String = "Safe Message"
)

object SpamDetector {

    private val urlRegex = Regex(
        """(?i)\b(https?://[^\s<>"')\]}]+|www\.[^\s<>"')\]}]+|(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?:/[^\s<>"')\]}]*)?|(?:[a-z0-9-]+\.)+(?:com|in|co\.in|org|net|gov\.in|nic\.in|edu|be|xyz|top|vip|icu|click|tk|ml|ga|cf|gq|site|online|info|link|shop|live|buzz|ly|me|io|to)(?:/[^\s<>"')\]}]*)?)"""
    )

    // Verified official & major everyday domains that must NOT be falsely flagged on their own
    private val trustedDomains = setOf(
        "youtube.com", "youtu.be", "youtube-nocookie.com",
        "google.com", "google.co.in", "goo.gl", "maps.app.goo.gl", "play.google.com",
        "instagram.com", "facebook.com", "fb.com", "fb.watch", "whatsapp.com", "wa.me",
        "twitter.com", "x.com", "linkedin.com", "lnkd.in", "wikipedia.org", "github.com",
        "microsoft.com", "apple.com", "netflix.com", "spotify.com", "hotstar.com", "jiocinema.com",
        "amazon.in", "amazon.com", "amzn.to", "flipkart.com", "myntra.com", "meesho.com",
        "swiggy.com", "zomato.com", "bigbasket.com", "blinkit.com", "zepto.com",
        "sbi.co.in", "onlinesbi.sbi", "onlinesbi.com", "hdfcbank.com", "hdfcbank.net",
        "icicibank.com", "axisbank.com", "axisbank.co.in", "kotak.com",
        "paytm.com", "phonepe.com", "airtel.in", "jio.com", "irctc.co.in",
        "indiapost.gov.in", "uidai.gov.in", "incometax.gov.in", "parivahan.gov.in",
        "sancharsaathi.gov.in", "cybercrime.gov.in", "gov.in", "nic.in",
        "bescom.karnataka.gov.in", "bescom.co.in", "mahadiscom.in"
    )

    private val shorteners = setOf(
        "bit.ly", "tinyurl.com", "cutt.ly", "t.co", "rb.gy", "is.gd",
        "shorturl.at", "tiny.cc", "ow.ly", "rebrand.ly", "s.id", "v.gd"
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
        // High-risk third-party file hosts often abused for malware
        Regex("""\b(mediafire\.com|mega\.nz|anonfiles|gofile\.io)\b""", RegexOption.IGNORE_CASE) to
            Pair(40, "High-risk external file-download host"),
        // Risky archive or macro attachments
        Regex("""\.(zip|rar|7z|docm|xlsm)\b""", RegexOption.IGNORE_CASE) to
            Pair(42, "Risky archive or macro-enabled file extension"),
        // Drive/Dropbox only flagged strongly when paired with urgent/download/invoice lure language
        Regex("""\b(drive\.google\.com|dropbox\.com|wetransfer\.com)\b""", RegexOption.IGNORE_CASE) to
            Pair(22, "Cloud file link — verify sender before downloading"),
        Regex("""\b(important\s*file|urgent\s*(file|bill|pdf|invoice|challan|notice)|file\s*bhej\w*)\b.{0,45}\b(download|install|turant|open\s*karo|kholo)\b|\b(bill|invoice|challan|file)\b.{0,35}\b(download\s*karo|install\s*karo)\b""", RegexOption.IGNORE_CASE) to
            Pair(40, "Pushes you to download an unsolicited file")
    )

    private val spamPatterns = listOf(
        Regex("""\b(earn|kamaye|ghar\s*baithe|work\s*from\s*home|part.?time|youtube\s*like|telegram\s*(task|group|job|earn|channel|crypto)|daily\s*task)\b""", RegexOption.IGNORE_CASE) to
            Pair(36, "Part-time job / task lure"),
        Regex("""\b(stock\s*tips?|share\s*market|paisa\s*double|crypto|usdt|trading\s*group)\b""", RegexOption.IGNORE_CASE) to
            Pair(40, "Investment / trading group spam"),
        Regex("""\b(congratulations|lottery|kbc|prize|winner|jackpot|crore)\b""", RegexOption.IGNORE_CASE) to
            Pair(42, "Lottery or prize winning claim")
    )

    private val dltHeaderRegex = Regex("""^[A-Z]{2}-([A-Z0-9]{4,9})(?:-([PTSG]))?$""", RegexOption.IGNORE_CASE)
    private val knownCompanyRegex = Regex(
        """(HDFC|SBI|ICICI|AXIS|KOTAK|PNB|BOB|INDUS|PAYTM|PHNPE|GPAY|SWIGGY|ZOMATO|AMAZON|AMZN|FLPKRT|AIRTEL|JIO|VODA|BSNL|UBER|OLA|IRCTC|INDPST|UIDAI|EPFO|MYNTRA|MEESHO|BLUDRT|DLHVRY|YOUTUB|GOOGLE|INSTAG)""",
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

    fun isTrustedHost(host: String): Boolean {
        val h = host.lowercase(Locale.ROOT).trimEnd('.')
        if (h.isBlank()) return false
        return trustedDomains.any { h == it || h.endsWith(".$it") }
    }

    fun extractUrls(text: String): List<String> =
        urlRegex.findAll(text).map { it.value.trimEnd('.', ',', ';', '!', ')', ']') }.distinct().toList()

    fun analyze(
        sender: String,
        body: String,
        channel: String,
        learnedTag: CallerTag? = null,
        learnedCount: Int = 0,
        resolvedUrls: List<String> = emptyList()
    ): ScanReport {
        val cleanSender = sender.trim()
        val text = body.trim()
        var score = 0
        val reasons = mutableListOf<String>()

        // 1. Inspect extracted + redirect-resolved URLs
        val originalUrls = extractUrls(text)
        val allUrls = (originalUrls + resolvedUrls).distinct()
        var trustedHostSeen: String? = null
        var hasUntrustedUrl = false

        for (raw in allUrls) {
            val normalized = if (raw.startsWith("http://", true) || raw.startsWith("https://", true)) raw else "http://$raw"
            val host = try {
                (URI(normalized).host ?: "").lowercase(Locale.ROOT).trimEnd('.')
            } catch (_: Exception) {
                ""
            }
            if (host.isBlank()) continue

            if (isTrustedHost(host)) {
                trustedHostSeen = host.removePrefix("www.")
                // Even on trusted hosts, direct .apk downloads are dangerous
                if (raw.lowercase(Locale.ROOT).contains(".apk")) {
                    score += 45
                    reasons += "Direct Android .apk download link"
                }
                continue
            }

            hasUntrustedUrl = true

            if (host.matches(Regex("""^(\d{1,3}\.){3}\d{1,3}$"""))) {
                score += 45
                reasons += "Raw IP address link ($host)"
            }
            if (shorteners.any { host == it || host.endsWith(".$it") }) {
                score += 28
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
            if (raw.lowercase(Locale.ROOT).contains(".apk")) {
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
        if (mentionsBank && personalMobile && (hasUntrustedUrl || score >= 20)) {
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

        // 5. Factor in learned sender memory (never downgrade a phishing detection or official domain)
        if (learnedTag != null && score < 60 && !(trustedHostSeen != null && !hasUntrustedUrl)) {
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
            isKnownCompany || dltSuffix in setOf("S", "T", "G") || (isCompanyText && !personalMobile) || trustedHostSeen != null || learnedTag == CallerTag.COMPANY_BANK -> CallerTag.COMPANY_BANK
            else -> CallerTag.SAFE
        }

        if (reasons.isEmpty()) {
            if (trustedHostSeen != null && !hasUntrustedUrl) {
                reasons += "Verified official site ($trustedHostSeen)"
            } else if (callerTag == CallerTag.COMPANY_BANK) {
                reasons += "Official company/bank service header ($cleanSender)"
            }
        }

        val isOtpOrBank = Regex("""\b(otp|debited|credited|avl\s*bal|available\s*balance|card\s*xx|bank|transaction|upi)\b""", RegexOption.IGNORE_CASE).containsMatchIn(text)
        val isOrderDelivery = Regex("""\b(order\s*(confirmed|shipped|delivered|id)|out\s*for\s*delivery|dispatch|swiggy|zomato|amazon|flipkart|blinkit|zepto|myntra|meesho)\b""", RegexOption.IGNORE_CASE).containsMatchIn(text)
        val isVideoLink = allUrls.any {
            val l = it.lowercase(Locale.ROOT)
            l.contains("youtube.com") || l.contains("youtu.be") || l.contains("fb.watch") || l.contains("instagram.com/reel")
        }

        val messageType = when {
            callerTag == CallerTag.PHISHING -> "Scam / Phishing"
            callerTag == CallerTag.PROMOTION -> "Promotion / Offer"
            callerTag == CallerTag.SPAM -> "Spam / Suspicious"
            isOtpOrBank && (callerTag == CallerTag.COMPANY_BANK || !personalMobile) -> "OTP / Bank Alert"
            isOrderDelivery -> "Order / Delivery"
            isVideoLink -> "YouTube / Video Link"
            trustedHostSeen != null -> "Official Link"
            callerTag == CallerTag.COMPANY_BANK -> "Company / Service"
            else -> "Personal / Safe Message"
        }

        val spoken = when (messageType) {
            "Scam / Phishing" -> "Khatra! $channel par phishing scam message aaya hai. Link mat kholo aur OTP share mat karo."
            "Promotion / Offer" -> "Dhyan dein! $channel par promotional offer message aaya hai."
            "Spam / Suspicious" -> "Savdhaan! $channel par spam message aaya hai. Anjaan link par click mat karo."
            "OTP / Bank Alert" -> "$channel par OTP ya bank alert aaya hai. Safe lag raha hai, OTP kisi ko mat batana."
            "Order / Delivery" -> "$channel par order ya delivery update aaya hai. Safe message hai."
            "YouTube / Video Link" -> "$channel par YouTube ya video link aaya hai. Safe message hai."
            "Official Link" -> "$channel par official link aaya hai. Safe message hai."
            "Company / Service" -> "$channel par company ka safe alert aaya hai."
            else -> "$channel par $cleanSender se safe message aaya hai."
        }

        return ScanReport(
            verdict = verdict,
            callerTag = callerTag,
            riskScore = finalScore,
            sender = cleanSender.ifBlank { "Unknown" },
            channel = channel,
            reasons = reasons.distinct().take(3),
            spokenAlert = spoken,
            extractedUrls = originalUrls,
            messageType = messageType
        )
    }
}
