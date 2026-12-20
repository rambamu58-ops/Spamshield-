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

    private const val CHANNEL_PHISHING = "spamshield_phishing"
    private const val CHANNEL_SPAM = "spamshield_spam"
    private const val CHANNEL_SAFE = "spamshield_safe"

    private var tts: TextToSpeech? = null

    fun ensureChannels(context: Context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL_PHISHING, "Phishing Alerts", NotificationManager.IMPORTANCE_HIGH)
        )
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL_SPAM, "Spam Warnings", NotificationManager.IMPORTANCE_DEFAULT)
        )
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL_SAFE, "Safe Checks", NotificationManager.IMPORTANCE_LOW)
        )
    }

    fun triggerAlert(context: Context, report: ScanReport, alertOnSafe: Boolean = false) {
        if (report.verdict == Verdict.SAFE && !alertOnSafe) return

        ensureChannels(context)
        vibrate(context, report.verdict)
        showNotification(context, report)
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
        val title = "${report.verdict.label} (${report.riskScore}/100) · ${report.channel} from ${report.sender}"

        val notification = NotificationCompat.Builder(context, channelId)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle(title)
            .setContentText(summary)
            .setStyle(NotificationCompat.BigTextStyle().bigText(summary))
            .setPriority(
                if (report.verdict == Verdict.PHISHING) NotificationCompat.PRIORITY_HIGH
                else NotificationCompat.PRIORITY_DEFAULT
            )
            .setAutoCancel(true)
            .build()

        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.notify((System.currentTimeMillis() and 0x7FFFFFFF).toInt(), notification)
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
