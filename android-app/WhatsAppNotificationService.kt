package com.spamshield.ai

import android.app.Notification
import android.os.Build
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import java.util.concurrent.Executors

/**
 * Monitors ALL major messaging & social apps in real time:
 * WhatsApp, SMS/RCS (Google Messages + OEM SMS), Instagram, Telegram, Messenger,
 * Snapchat, Gmail, Outlook, Yahoo Mail, LinkedIn, X, Discord, and Signal.
 *
 * Also safely resolves shortened redirects (HEAD-only, no downloads) and optionally runs
 * backend Google Search deep verification for suspicious messages/links.
 */
class WhatsAppNotificationService : NotificationListenerService() {

    private val executor = Executors.newSingleThreadExecutor()

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        if (sbn == null) return
        val pkg = sbn.packageName ?: return
        if (pkg == packageName) return

        // Dynamically verify app is supported AND currently installed (drops uninstalled apps automatically)
        val channel = AppRegistry.getChannelLabel(pkg) ?: return
        if (!AppRegistry.isInstalled(this, pkg)) return
        val notification = sbn.notification ?: return

        // Ignore group summary cards
        if ((notification.flags and Notification.FLAG_GROUP_SUMMARY) != 0) return

        val extras = notification.extras ?: return
        val convTitle: String? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            extras.getCharSequence(Notification.EXTRA_CONVERSATION_TITLE)?.toString()
        } else {
            null
        }
        val sender = (
            extras.getCharSequence(Notification.EXTRA_TITLE)?.toString()
                ?: convTitle
                ?: "Unknown"
            ).trim()

        val text = (
            extras.getCharSequence(Notification.EXTRA_BIG_TEXT)?.toString()
                ?: extras.getCharSequence(Notification.EXTRA_TEXT)?.toString()
                ?: ""
            ).trim()

        if (text.isBlank()) return
        if (
            text.contains("new messages", ignoreCase = true) ||
            text.contains("checking for new", ignoreCase = true) ||
            text.contains("messages from", ignoreCase = true) ||
            text.contains("is typing", ignoreCase = true)
        ) {
            return
        }

        val notifKey = sbn.key
        val isSmsApp = channel == "SMS"
        val announceSafe = isSmsApp || LinkInspector.isSpeakAllSafeEnabled(this)
        val learned = LearnedStore.predict(this, sender, text)
        val initialReport = SpamDetector.analyze(
            sender = sender,
            body = text,
            channel = channel,
            learnedTag = learned?.tag,
            learnedCount = learned?.count ?: 0
        )

        // Show fast instant assistant alert (tells you app + exact message type)
        AlertNotifier.triggerAlert(
            context = this,
            report = initialReport,
            alertOnSafe = announceSafe,
            rawBody = text
        )

        // If user opted in, dismiss the notification banner of clear phishing threats
        if (LinkInspector.isAutoDismissEnabled(this) && initialReport.verdict == Verdict.PHISHING) {
            try {
                cancelNotification(notifKey)
            } catch (_: Exception) {
                // Ignore if system refuses cancellation
            }
        }

        // Background safe redirect unshortening + optional Google Search backend deep check
        val hasUntrustedUrl = initialReport.extractedUrls.any { raw ->
            val host = try {
                java.net.URI(if (raw.startsWith("http", true)) raw else "http://$raw").host.orEmpty()
            } catch (_: Exception) { "" }
            host.isNotBlank() && !SpamDetector.isTrustedHost(host)
        }

        if (LinkInspector.isDeepResearchEnabled(this) && (hasUntrustedUrl || initialReport.verdict != Verdict.SAFE)) {
            val svc = this@WhatsAppNotificationService
            executor.execute {
                // Step 1: Safe HEAD-only redirect resolution (peeks inside shortened links)
                val resolved = initialReport.extractedUrls.map { LinkInspector.resolveRedirects(it) }
                val refined = SpamDetector.analyze(
                    sender = sender,
                    body = text,
                    channel = channel,
                    learnedTag = learned?.tag,
                    learnedCount = learned?.count ?: 0,
                    resolvedUrls = resolved
                )

                // Step 2: Optional live Google Search verification via SpamShield AI server
                val web = LinkInspector.callDeepResearch(svc, channel, sender, text)
                if (web != null) {
                    val webTag = when {
                        web.verdict == Verdict.PHISHING -> CallerTag.PHISHING
                        web.category.contains("promo", ignoreCase = true) -> CallerTag.PROMOTION
                        web.verdict == Verdict.SPAM -> CallerTag.SPAM
                        web.category.contains("bank", ignoreCase = true) || web.category.contains("otp", ignoreCase = true) -> CallerTag.COMPANY_BANK
                        else -> CallerTag.SAFE
                    }
                    val webReasons = mutableListOf<String>()
                    if (web.sourceCount > 0) {
                        webReasons += "Web verified (${web.sourceCount} sources)"
                    }
                    if (web.researchSummary.isNotBlank()) {
                        webReasons += web.researchSummary.take(140)
                    }
                    val webMessageType = when (webTag) {
                        CallerTag.PHISHING -> "Scam / Phishing"
                        CallerTag.PROMOTION -> "Promotion / Offer"
                        CallerTag.SPAM -> "Spam / Suspicious"
                        CallerTag.COMPANY_BANK -> "OTP / Bank Alert"
                        CallerTag.SAFE -> "Personal / Safe Message"
                    }
                    val webReport = refined.copy(
                        verdict = web.verdict,
                        callerTag = webTag,
                        riskScore = web.riskScore,
                        reasons = webReasons.ifEmpty { refined.reasons },
                        messageType = webMessageType,
                        spokenAlert = when (webTag) {
                            CallerTag.PHISHING -> "Khatra! Deep web check mein $channel par phishing threat mila hai."
                            CallerTag.PROMOTION -> "Dhyan dein! $channel par promotional message mila hai."
                            CallerTag.SPAM -> "Savdhaan! Deep web check mein $channel par spam mila hai."
                            else -> "$channel message web verification mein safe mila hai."
                        }
                    )
                    // Notify update if verdict changed OR phishing confirmed
                    if (webReport.verdict != initialReport.verdict || webReport.verdict == Verdict.PHISHING) {
                        AlertNotifier.triggerAlert(
                            context = svc,
                            report = webReport,
                            alertOnSafe = true,
                            rawBody = "" // Skip dedup so refined verdict displays
                        )
                    }
                } else if (refined.verdict != initialReport.verdict) {
                    AlertNotifier.triggerAlert(
                        context = svc,
                        report = refined,
                        alertOnSafe = true,
                        rawBody = ""
                    )
                }
            }
        }
    }
}
