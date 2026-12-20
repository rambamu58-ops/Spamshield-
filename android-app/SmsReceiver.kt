package com.spamshield.ai

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.provider.Telephony

/**
 * Fires instantly whenever a real SMS arrives on the phone (Truecaller-style),
 * checks learned sender memory + rules locally, vibrates, speaks aloud, and pops up an alert.
 */
class SmsReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Telephony.Sms.Intents.SMS_RECEIVED_ACTION) return

        val messages = Telephony.Sms.Intents.getMessagesFromIntent(intent)
        if (messages.isEmpty()) return

        val sender = messages.first().displayOriginatingAddress ?: "Unknown"
        val fullBody = messages.joinToString("") { it.displayMessageBody ?: "" }
        val learned = LearnedStore.predictSender(context, sender)

        val report = SpamDetector.analyze(
            sender = sender,
            body = fullBody,
            channel = "SMS",
            learnedTag = learned?.tag,
            learnedCount = learned?.count ?: 0
        )
        AlertNotifier.triggerAlert(context, report, alertOnSafe = true)
    }
}
