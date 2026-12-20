package com.spamshield.ai

import android.app.Notification
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification

/**
 * Monitors incoming WhatsApp, WhatsApp Business, Google Messages (SMS + RCS),
 * and OEM SMS app notifications in real time, checks learned sender memory + rules locally,
 * and triggers an instant heads-up popup, vibration, and Hinglish voice alert.
 */
class WhatsAppNotificationService : NotificationListenerService() {

    private val whatsappPackages = setOf(
        "com.whatsapp",
        "com.whatsapp.w4b"
    )

    private val smsPackages = setOf(
        "com.google.android.apps.messaging", // Google Messages (SMS + RCS)
        "com.samsung.android.messaging",     // Samsung Messages
        "com.android.mms",                   // Stock AOSP SMS
        "com.coloros.mms",                   // Oppo / Realme ColorOS Messages
        "com.oplus.mms",                     // OnePlus / Realme / Oppo
        "com.oneplus.mms",                   // OnePlus Messages
        "com.xiaomi.mms",                    // Xiaomi / Redmi / POCO
        "com.miui.mms",                      // MIUI Messages
        "com.vivo.mms",                      // Vivo Messages
        "com.iqoo.mms"                       // iQOO Messages
    )

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        if (sbn == null) return
        val pkg = sbn.packageName ?: return

        // Ignore our own notifications to prevent loops
        if (pkg == packageName) return

        val isWhatsApp = pkg in whatsappPackages
        val isSmsApp = pkg in smsPackages
        if (!isWhatsApp && !isSmsApp) return

        val notification = sbn.notification ?: return
        // Ignore Android group summary cards
        if ((notification.flags and Notification.FLAG_GROUP_SUMMARY) != 0) return

        val extras = notification.extras ?: return
        val sender = (
            extras.getCharSequence(Notification.EXTRA_TITLE)?.toString()
                ?: extras.getCharSequence(Notification.EXTRA_CONVERSATION_TITLE)?.toString()
                ?: "Unknown"
            ).trim()

        val text = (
            extras.getCharSequence(Notification.EXTRA_BIG_TEXT)?.toString()
                ?: extras.getCharSequence(Notification.EXTRA_TEXT)?.toString()
                ?: ""
            ).trim()

        if (text.isBlank()) return
        // Ignore summary lines like "3 new messages" or "Checking for new messages"
        if (
            text.contains("new messages", ignoreCase = true) ||
            text.contains("checking for new", ignoreCase = true) ||
            text.contains("messages from", ignoreCase = true)
        ) {
            return
        }

        val channel = if (isSmsApp) "SMS" else "WhatsApp"
        val learned = LearnedStore.predictSender(this, sender)
        val report = SpamDetector.analyze(
            sender = sender,
            body = text,
            channel = channel,
            learnedTag = learned?.tag,
            learnedCount = learned?.count ?: 0
        )

        // Always show SMS status popup (Safe / Company / Promotion / Spam / Phishing)
        // For WhatsApp, pop up immediately for Spam / Promotion / Phishing threats
        AlertNotifier.triggerAlert(
            context = this,
            report = report,
            alertOnSafe = isSmsApp,
            rawBody = text
        )
    }
}
