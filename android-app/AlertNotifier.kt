package com.spamshield.ai

import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.os.Build
import android.os.VibrationEffect
import android.os.Vibrator
import android.os.VibratorManager
import android.speech.tts.TextToSpeech
import androidx.core.app.NotificationCompat
import java.util.Locale

object AlertNotifier {

    // v2 channel IDs so Android applies IMPORTANCE_HIGH heads-up popups immediately on update
    private const val CHANNEL_PHISHING = "spamshield_phishing_v2"
    private const val CHANNEL_SPAM = "spamshield_spam_v2"
    private const val CHANNEL_SAFE = "spamshield_safe_v2"

    private const val DEDUP_WINDOW_MS = 6000L
    private var lastSignature: String = ""
    private var lastAlertTimeMs: Long = 0L

    private var tts: TextToSpeech? = null

    fun ensureChannels(context: Context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager

        val phishing = NotificationChannel(
            CHANNEL_PHISHING,
            "Phishing & Scam Alerts",
            NotificationManager.IMPORTANCE_HIGH
        ).apply {
            enableVibration(true)
            description = "Instant heads-up alerts for dangerous phishing or scam messages."
        }

        val spam = NotificationChannel(
            CHANNEL_SPAM,
            "Spam & Promotion Warnings",
            NotificationManager.IMPORTANCE_HIGH
        ).apply {
            enableVibration(true)
            description = "Instant heads-up alerts for spam and promotional SMS or WhatsApp messages."
        }

        val safe = NotificationChannel(
            CHANNEL_SAFE,
            "Company & Safe SMS Checks",
            NotificationManager.IMPORTANCE_HIGH
        ).apply {
            description = "Shows safe/company status popup for incoming SMS messages."
        }

        nm.createNotificationChannel(phishing)
        nm.createNotificationChannel(spam)
        nm.createNotificationChannel(safe)
    }

    @Synchronized
    private fun isDuplicate(report: ScanReport, body: String): Boolean {
        val now = System.currentTimeMillis()
        val normalizedBody = body.trim().lowercase(Locale.ROOT).take(80)
        val sig = "${report.channel}|${normalizedBody}"
        if (sig == lastSignature && (now - lastAlertTimeMs) < DEDUP_WINDOW_MS) {
            return true
        }
        lastSignature = sig
        lastAlertTimeMs = now
        return false
    }

    fun triggerAlert(
        context: Context,
        report: ScanReport,
        alertOnSafe: Boolean = false,
        rawBody: String = ""
    ) {
        if (rawBody.isNotBlank() && isDuplicate(report, rawBody)) {
            return
        }

        // Always remember scanned sender + keywords locally for on-device AI learning
        LearnedStore.record(context, report.sender, report.callerTag, rawBody)

        if (report.verdict == Verdict.SAFE && !alertOnSafe) return

        ensureChannels(context)
        // Show heads-up notification & vibrate first so they always fire instantly
        showNotification(context, report)
        vibrate(context, report.verdict)
        speak(context, report.spokenAlert)
    }

    private fun vibrate(context: Context, verdict: Verdict) {
        val pattern = when (verdict) {
            Verdict.PHISHING -> longArrayOf(0, 280, 100, 280, 100, 420)
            Verdict.SPAM -> longArrayOf(0, 160, 90, 160)
            Verdict.SAFE -> longArrayOf(0, 80)
        }
        val vibrator: Vibrator? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            val vm = context.getSystemService(Context.VIBRATOR_MANAGER_SERVICE) as VibratorManager
            vm.defaultVibrator
        } else {
            @Suppress("DEPRECATION")
            context.getSystemService(Context.VIBRATOR_SERVICE) as Vibrator
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            vibrator?.vibrate(VibrationEffect.createWaveform(pattern, -1))
        } else {
            @Suppress("DEPRECATION")
            vibrator?.vibrate(pattern, -1)
        }
    }

    private fun showNotification(context: Context, report: ScanReport) {
        val channelId = when (report.verdict) {
            Verdict.PHISHING -> CHANNEL_PHISHING
            Verdict.SPAM -> CHANNEL_SPAM
            Verdict.SAFE -> CHANNEL_SAFE
        }
        val summary = if (report.reasons.isNotEmpty()) {
            report.reasons.joinToString(" · ")
        } else {
            "No major scam patterns detected."
        }
        val statusIcon = when (report.verdict) {
            Verdict.PHISHING -> "🚨"
            Verdict.SPAM -> "⚠️"
            Verdict.SAFE -> "✅"
        }
        val title = "$statusIcon ${report.messageType} (${report.riskScore}/100) · ${report.channel}"

        val notification = NotificationCompat.Builder(context, channelId)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle(title)
            .setSubText(report.sender)
            .setContentText(summary)
            .setStyle(NotificationCompat.BigTextStyle().bigText("From: ${report.sender}\n$summary"))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_MESSAGE)
            .setAutoCancel(true)
            .build()

        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        try {
            nm.notify((System.currentTimeMillis() and 0x7FFFFFFF).toInt(), notification)
        } catch (_: SecurityException) {
            // Notification permission not yet granted on Android 13+
        }
    }

    private fun speak(context: Context, message: String) {
        val appCtx = context.applicationContext
        if (tts == null) {
            tts = TextToSpeech(appCtx) { status ->
                if (status == TextToSpeech.SUCCESS) {
                    tts?.language = Locale("hi", "IN")
                    tts?.speak(message, TextToSpeech.QUEUE_FLUSH, null, "spamshield_alert")
                }
            }
        } else {
            tts?.language = Locale("hi", "IN")
            tts?.speak(message, TextToSpeech.QUEUE_FLUSH, null, "spamshield_alert")
        }
    }
}
