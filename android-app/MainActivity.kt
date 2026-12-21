package com.spamshield.ai

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.widget.Button
import android.widget.CheckBox
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat

class MainActivity : AppCompatActivity() {

    private val permissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { _ ->
        updateStatus()
    }

    private lateinit var statusView: TextView
    private lateinit var statsView: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        AlertNotifier.ensureChannels(this)

        val scroll = ScrollView(this)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 72, 48, 64)
        }

        val title = TextView(this).apply {
            text = "SpamShield AI"
            textSize = 26f
        }
        statusView = TextView(this).apply {
            textSize = 15f
            setPadding(0, 20, 0, 10)
        }
        statsView = TextView(this).apply {
            textSize = 13f
            setPadding(0, 0, 0, 22)
        }

        val announceSafeBox = CheckBox(this).apply {
            text = "Assistant mode: announce safe messages on all apps (WhatsApp, Insta, SMS, Mail)"
            isChecked = LinkInspector.isSpeakAllSafeEnabled(this@MainActivity)
            setOnCheckedChangeListener { _, checked ->
                LinkInspector.setSpeakAllSafeEnabled(this@MainActivity, checked)
            }
        }
        val deepCheckBox = CheckBox(this).apply {
            text = "Deep web verification + safe link redirect check"
            isChecked = LinkInspector.isDeepResearchEnabled(this@MainActivity)
            setOnCheckedChangeListener { _, checked ->
                LinkInspector.setDeepResearchEnabled(this@MainActivity, checked)
            }
        }
        val autoDismissBox = CheckBox(this).apply {
            text = "Auto-dismiss phishing notification banners (does not delete in-app chats)"
            isChecked = LinkInspector.isAutoDismissEnabled(this@MainActivity)
            setOnCheckedChangeListener { _, checked ->
                LinkInspector.setAutoDismissEnabled(this@MainActivity, checked)
            }
        }

        val requestBtn = Button(this).apply {
            text = "1. Allow SMS & Alert Permissions"
            setOnClickListener { requestRequiredPermissions() }
        }
        val notifAccessBtn = Button(this).apply {
            text = "2. Enable All-App Guard (WhatsApp, SMS, Insta, Telegram, Mail)"
            setOnClickListener {
                startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
            }
        }
        val testYoutubeBtn = Button(this).apply {
            text = "Test Official YouTube Link (Safe)"
            setOnClickListener {
                val sample = SpamDetector.analyze(
                    sender = "YouTube",
                    body = "Bhai ye YouTube video dekh lo https://youtu.be/dQw4w9WgXcQ",
                    channel = "WhatsApp"
                )
                AlertNotifier.triggerAlert(this@MainActivity, sample, alertOnSafe = true)
                updateStatus()
            }
        }
        val testCompanyBtn = Button(this).apply {
            text = "Test Company / Bank Alert"
            setOnClickListener {
                val sample = SpamDetector.analyze(
                    sender = "VM-HDFCBK",
                    body = "482910 is your OTP for Rs 1,250 at SWIGGY. Do NOT share this OTP.",
                    channel = "SMS"
                )
                AlertNotifier.triggerAlert(this@MainActivity, sample, alertOnSafe = true)
                updateStatus()
            }
        }
        val testPromoBtn = Button(this).apply {
            text = "Test Promotion Alert"
            setOnClickListener {
                val sample = SpamDetector.analyze(
                    sender = "AX-LOANPR-P",
                    body = "Festive Offer! Pre-approved loan with FLAT 20% OFF processing fee. Reply STOP to opt out.",
                    channel = "SMS"
                )
                AlertNotifier.triggerAlert(this@MainActivity, sample, alertOnSafe = true)
                updateStatus()
            }
        }
        val testPhishingBtn = Button(this).apply {
            text = "Test Phishing Vibration + Voice Alert"
            setOnClickListener {
                val sample = SpamDetector.analyze(
                    sender = "+91 81004 92318",
                    body = "Dear customer, your SBI YONO KYC expires today. Update at http://sbi-kyc-update.xyz/verify",
                    channel = "SMS"
                )
                AlertNotifier.triggerAlert(this@MainActivity, sample, alertOnSafe = true)
                updateStatus()
            }
        }
        val resetBtn = Button(this).apply {
            text = "Reset Learned Memory"
            setOnClickListener {
                LearnedStore.reset(this@MainActivity)
                updateStatus()
            }
        }

        root.addView(title)
        root.addView(statusView)
        root.addView(statsView)
        root.addView(announceSafeBox)
        root.addView(deepCheckBox)
        root.addView(autoDismissBox)
        root.addView(requestBtn)
        root.addView(notifAccessBtn)
        root.addView(testYoutubeBtn)
        root.addView(testCompanyBtn)
        root.addView(testPromoBtn)
        root.addView(testPhishingBtn)
        root.addView(resetBtn)
        scroll.addView(root)
        setContentView(scroll)
        updateStatus()
    }

    override fun onResume() {
        super.onResume()
        updateStatus()
    }

    private fun requestRequiredPermissions() {
        val perms = mutableListOf(
            Manifest.permission.RECEIVE_SMS,
            Manifest.permission.READ_SMS
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            perms += Manifest.permission.POST_NOTIFICATIONS
        }
        permissionLauncher.launch(perms.toTypedArray())
    }

    private fun isNotificationListenerEnabled(): Boolean {
        val flat = Settings.Secure.getString(contentResolver, "enabled_notification_listeners") ?: return false
        return flat.contains(packageName)
    }

    private fun updateStatus() {
        val smsGranted = ContextCompat.checkSelfPermission(
            this,
            Manifest.permission.RECEIVE_SMS
        ) == PackageManager.PERMISSION_GRANTED
        val waGranted = isNotificationListenerEnabled()
        val installedApps = AppRegistry.getInstalledAppNames(this)
        val appsSummary = if (installedApps.isNotEmpty()) {
            installedApps.joinToString(" · ")
        } else {
            "None detected"
        }

        val smsLine = if (smsGranted) "SMS Guard: ACTIVE" else "SMS Guard: Needs permission (tap step 1)"
        val waLine = if (waGranted) {
            "All-App Assistant: ACTIVE"
        } else {
            "All-App Assistant: Off (tap step 2)"
        }
        statusView.text = "$smsLine\n$waLine\nActive installed apps (${installedApps.size}): $appsSummary"

        val total = LearnedStore.totalLearned(this)
        val senders = LearnedStore.totalSenders(this)
        val keywords = LearnedStore.totalKeywords(this)
        statsView.text = "On-device AI brain: $total messages · $senders senders · $keywords patterns learned"
    }
}
