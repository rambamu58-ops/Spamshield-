package com.spamshield.ai

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.provider.Telephony

/**
 * Fires instantly whenever a classic carrier SMS arrives on the phone,
 * checks learned sender memory + rules locally, vibrates, speaks aloud, and pops up an alert.
 * Deduplicated with WhatsAppNotificationService so RCS + classic SMS never double-alert.
 */
class SmsReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Telephony.Sms.Intents.SMS_RECEIVED_ACTION) return

        val messages = Telephony.Sms.Intents.getMessagesFromIntent(intent)
        if (messages.isEmpty()) return

        val sender = messages.first().displayOriginatingAddress?.trim().orEmpty().ifBlank { "Unknown" }
        val fullBody = messages.joinToString("") { it.displayMessageBody ?: "" }.trim()
        if (fullBody.isBlank()) return

        val learned = LearnedStore.predict(context, sender, fullBody)

        val report = SpamDetector.analyze(
            sender = sender,
            body = fullBody,
            channel = "SMS",
            learnedTag = learned?.tag,
            learnedCount = learned?.count ?: 0
        )
        AlertNotifier.triggerAlert(
            context = context,
            report = report,
            alertOnSafe = true,
            rawBody = fullBody
        )
    }
}
