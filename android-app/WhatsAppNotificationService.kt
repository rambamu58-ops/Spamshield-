package com.spamshield.ai

import android.app.Notification
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification

/**
 * Monitors incoming WhatsApp & WhatsApp Business message notifications in real time,
 * checks learned sender memory + rules locally, and triggers vibration + voice + alert banner.
 */
class WhatsAppNotificationService : NotificationListenerService() {

    private val whatsappPackages = setOf("com.whatsapp", "com.whatsapp.w4b")

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        if (sbn == null || sbn.packageName !in whatsappPackages) return

        val extras = sbn.notification.extras ?: return
        val sender = extras.getString(Notification.EXTRA_TITLE) ?: return
        val text = extras.getCharSequence(Notification.EXTRA_TEXT)?.toString() ?: return

        // Ignore summary lines like "3 new messages"
        if (text.isBlank() || text.contains("new messages", ignoreCase = true)) return

        val learned = LearnedStore.predictSender(this, sender)
        val report = SpamDetector.analyze(
            sender = sender,
            body = text,
            channel = "WhatsApp",
            learnedTag = learned?.tag,
            learnedCount = learned?.count ?: 0
        )
        AlertNotifier.triggerAlert(this, report, alertOnSafe = false)
    }
}
