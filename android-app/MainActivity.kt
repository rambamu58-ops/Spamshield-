package com.spamshield.ai

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.util.TypedValue
import android.view.ViewGroup
import android.widget.CheckBox
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import com.google.android.material.button.MaterialButton
import com.google.android.material.card.MaterialCardView

class MainActivity : AppCompatActivity() {

    private val permissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { _ ->
        updateStatus()
    }

    private lateinit var guardBadgeView: TextView
    private lateinit var appsListView: TextView
    private lateinit var statsView: TextView
    private lateinit var deepCheckBox: CheckBox

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        AlertNotifier.ensureChannels(this)

        val scroll = ScrollView(this)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(28), dp(18), dp(28))
        }

        // Header
        val title = TextView(this).apply {
            text = "SpamShield AI"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 26f)
            setTypeface(null, Typeface.BOLD)
        }
        val subtitle = TextView(this).apply {
            text = "On-device spam & phishing assistant · Play Store Edition"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            alpha = 0.75f
            setPadding(0, dp(2), 0, dp(16))
        }
        root.addView(title)
        root.addView(subtitle)

        // Status Card
        val statusCardContent = createCard(root, "Protection Status")
        guardBadgeView = TextView(this).apply {
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f)
            setTypeface(null, Typeface.BOLD)
        }
        appsListView = TextView(this).apply {
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            alpha = 0.85f
            setPadding(0, dp(6), 0, 0)
        }
        statusCardContent.addView(guardBadgeView)
        statusCardContent.addView(appsListView)

        // Setup Buttons Card
        val setupCardContent = createCard(root, "Quick Setup")
        val notifPermBtn = MaterialButton(this).apply {
            text = "1. Allow Alert Notifications"
            isAllCaps = false
            setOnClickListener { requestAlertPermission() }
        }
        val guardAccessBtn = MaterialButton(this).apply {
            text = "2. Enable All-App Guard"
            isAllCaps = false
            setOnClickListener { showProminentDisclosureThenOpenSettings() }
        }
        setupCardContent.addView(notifPermBtn, fullWidthParams())
        setupCardContent.addView(guardAccessBtn, fullWidthParams(topDp = 8))

        // Controls Card
        val controlsCardContent = createCard(root, "Assistant Controls")
        val announceSafeBox = CheckBox(this).apply {
            text = "Announce all message types (including Safe on WhatsApp, SMS/RCS, Insta, Mail)"
            isChecked = LinkInspector.isSpeakAllSafeEnabled(this@MainActivity)
            setOnCheckedChangeListener { _, checked ->
                LinkInspector.setSpeakAllSafeEnabled(this@MainActivity, checked)
            }
        }
        deepCheckBox = CheckBox(this).apply {
            text = "Optional: Cloud Deep Web Verification (sends suspicious text over HTTPS to check Google Search)"
            isChecked = LinkInspector.isDeepResearchEnabled(this@MainActivity)
            setOnCheckedChangeListener { _, checked ->
                if (checked && !LinkInspector.isDeepResearchEnabled(this@MainActivity)) {
                    confirmDeepResearchOptIn()
                } else {
                    LinkInspector.setDeepResearchEnabled(this@MainActivity, false)
                }
            }
        }
        val autoDismissBox = CheckBox(this).apply {
            text = "Auto-dismiss clear phishing notification banners"
            isChecked = LinkInspector.isAutoDismissEnabled(this@MainActivity)
            setOnCheckedChangeListener { _, checked ->
                LinkInspector.setAutoDismissEnabled(this@MainActivity, checked)
            }
        }
        controlsCardContent.addView(announceSafeBox)
        controlsCardContent.addView(deepCheckBox)
        controlsCardContent.addView(autoDismissBox)

        // On-Device Brain Card
        val brainCardContent = createCard(root, "On-Device AI Brain")
        statsView = TextView(this).apply {
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            setPadding(0, 0, 0, dp(10))
        }
        val resetBtn = MaterialButton(
            this,
            null,
            com.google.android.material.R.attr.materialButtonOutlinedStyle
        ).apply {
            text = "Delete All Local Learned Data"
            isAllCaps = false
            setOnClickListener { confirmDeleteLocalData() }
        }
        brainCardContent.addView(statsView)
        brainCardContent.addView(resetBtn, fullWidthParams())

        // Test Alerts Card
        val testCardContent = createCard(root, "Test Alerts")
        val testYoutubeBtn = outlinedButton("Test Official YouTube Link (Safe)") {
            val sample = SpamDetector.analyze(
                sender = "YouTube",
                body = "Bhai ye YouTube video dekh lo https://youtu.be/dQw4w9WgXcQ",
                channel = "WhatsApp"
            )
            AlertNotifier.triggerAlert(this@MainActivity, sample, alertOnSafe = true)
            updateStatus()
        }
        val testBankBtn = outlinedButton("Test Bank OTP Alert (Safe)") {
            val sample = SpamDetector.analyze(
                sender = "VM-HDFCBK",
                body = "482910 is your OTP for Rs 1,250 at SWIGGY. Do NOT share this OTP.",
                channel = "SMS"
            )
            AlertNotifier.triggerAlert(this@MainActivity, sample, alertOnSafe = true)
            updateStatus()
        }
        val testPromoBtn = outlinedButton("Test Promotion Alert") {
            val sample = SpamDetector.analyze(
                sender = "AX-LOANPR-P",
                body = "Festive Offer! Pre-approved loan with FLAT 20% OFF processing fee. Reply STOP to opt out.",
                channel = "SMS"
            )
            AlertNotifier.triggerAlert(this@MainActivity, sample, alertOnSafe = true)
            updateStatus()
        }
        val testPhishingBtn = outlinedButton("Test Phishing Voice + Vibration Alert") {
            val sample = SpamDetector.analyze(
                sender = "+91 81004 92318",
                body = "Dear customer, your SBI YONO KYC expires today. Update at http://sbi-kyc-update.xyz/verify",
                channel = "SMS"
            )
            AlertNotifier.triggerAlert(this@MainActivity, sample, alertOnSafe = true)
            updateStatus()
        }
        testCardContent.addView(testYoutubeBtn, fullWidthParams())
        testCardContent.addView(testBankBtn, fullWidthParams(topDp = 6))
        testCardContent.addView(testPromoBtn, fullWidthParams(topDp = 6))
        testCardContent.addView(testPhishingBtn, fullWidthParams(topDp = 6))

        // Privacy & Legal Card
        val privacyCardContent = createCard(root, "Privacy & Data Safety")
        val privacySummary = TextView(this).apply {
            text = "Offline-first protection. No ads, no trackers, no contact uploads. Zero messages leave your phone unless you opt into Cloud Deep Web Verification."
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
            alpha = 0.85f
            setPadding(0, 0, 0, dp(10))
        }
        val privacyBtn = outlinedButton("View Privacy Policy & Disclosures") {
            showPrivacyPolicyDialog()
        }
        privacyCardContent.addView(privacySummary)
        privacyCardContent.addView(privacyBtn, fullWidthParams())

        scroll.addView(root)
        setContentView(scroll)
        updateStatus()
    }

    override fun onResume() {
        super.onResume()
        updateStatus()
    }

    private fun createCard(parent: LinearLayout, heading: String): LinearLayout {
        val card = MaterialCardView(this).apply {
            radius = dp(16).toFloat()
            cardElevation = dp(1).toFloat()
            setContentPadding(dp(16), dp(14), dp(16), dp(14))
        }
        val cardParams = LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT
        ).apply {
            bottomMargin = dp(12)
        }
        val inner = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }
        val label = TextView(this).apply {
            text = heading
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            setTypeface(null, Typeface.BOLD)
            setPadding(0, 0, 0, dp(8))
        }
        inner.addView(label)
        card.addView(inner)
        parent.addView(card, cardParams)
        return inner
    }

    private fun outlinedButton(label: String, onClick: () -> Unit): MaterialButton =
        MaterialButton(
            this,
            null,
            com.google.android.material.R.attr.materialButtonOutlinedStyle
        ).apply {
            text = label
            isAllCaps = false
            setOnClickListener { onClick() }
        }

    private fun fullWidthParams(topDp: Int = 0): LinearLayout.LayoutParams =
        LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT
        ).apply {
            topMargin = dp(topDp)
        }

    private fun dp(value: Int): Int =
        TypedValue.applyDimension(
            TypedValue.COMPLEX_UNIT_DIP,
            value.toFloat(),
            resources.displayMetrics
        ).toInt()

    private fun requestAlertPermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            permissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        } else {
            updateStatus()
        }
    }

    private fun showProminentDisclosureThenOpenSettings() {
        if (LinkInspector.isDisclosureAccepted(this)) {
            startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
            return
        }
        AlertDialog.Builder(this)
            .setTitle("Notification Access Disclosure")
            .setMessage(
                "SpamShield AI accesses incoming message notifications (sender name and message text) from installed messaging apps such as WhatsApp, SMS/RCS, Instagram, Telegram, Messenger, and Email to identify spam, phishing links, and message types.\n\n" +
                    "• Analysis runs locally on your phone.\n" +
                    "• Nothing is sold, used for ads, or shared with third parties.\n" +
                    "• Cloud Deep Web Verification stays OFF unless you manually turn it on.\n\n" +
                    "Tap 'I Agree & Continue' to open Android Notification Access settings."
            )
            .setPositiveButton("I Agree & Continue") { _, _ ->
                LinkInspector.setDisclosureAccepted(this, true)
                startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
            }
            .setNegativeButton("Not Now", null)
            .show()
    }

    private fun confirmDeepResearchOptIn() {
        AlertDialog.Builder(this)
            .setTitle("Enable Cloud Deep Web Verification?")
            .setMessage(
                "When enabled, suspicious messages and unknown links are sent over encrypted HTTPS to SpamShield AI's server solely to run a real-time safety check via web search.\n\n" +
                    "No ads or tracking are used. You can turn this OFF anytime."
            )
            .setPositiveButton("Enable") { _, _ ->
                LinkInspector.setDeepResearchEnabled(this, true)
            }
            .setNegativeButton("Keep Offline") { _, _ ->
                LinkInspector.setDeepResearchEnabled(this, false)
                deepCheckBox.isChecked = false
            }
            .setOnCancelListener {
                LinkInspector.setDeepResearchEnabled(this, false)
                deepCheckBox.isChecked = false
            }
            .show()
    }

    private fun confirmDeleteLocalData() {
        AlertDialog.Builder(this)
            .setTitle("Delete All Local Data?")
            .setMessage("This permanently erases all learned senders, message keyword patterns, and local preferences from this device.")
            .setPositiveButton("Delete") { _, _ ->
                LearnedStore.reset(this)
                LinkInspector.clearSettings(this)
                deepCheckBox.isChecked = false
                updateStatus()
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun showPrivacyPolicyDialog() {
        AlertDialog.Builder(this)
            .setTitle("Privacy Policy & Data Safety")
            .setMessage(
                "• On-device first: All scanning and adaptive learning stay strictly inside this phone by default.\n" +
                    "• Minimal permissions: Only Notification Access (for message detection), Notifications (alerts), Vibration, and optional Internet.\n" +
                    "• No restricted SMS permissions: Compatible with Play Store policy by reading SMS/RCS through notification alerts.\n" +
                    "• No ads, no selling data, no contact uploads.\n" +
                    "• Delete anytime: Use 'Delete All Local Learned Data' to wipe all stored patterns immediately."
            )
            .setPositiveButton("Open Web Policy") { _, _ ->
                try {
                    startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(LinkInspector.PRIVACY_POLICY_URL)))
                } catch (_: Exception) {
                    // Ignore if no browser app is installed
                }
            }
            .setNegativeButton("Close", null)
            .show()
    }

    private fun isNotificationListenerEnabled(): Boolean {
        val flat = Settings.Secure.getString(contentResolver, "enabled_notification_listeners") ?: return false
        return flat.contains(packageName)
    }

    private fun updateStatus() {
        val alertPermGranted = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
        } else {
            true
        }
        val guardEnabled = isNotificationListenerEnabled()
        val installedApps = AppRegistry.getInstalledAppNames(this)
        val appsSummary = if (installedApps.isNotEmpty()) {
            installedApps.joinToString(" · ")
        } else {
            "None detected"
        }

        if (guardEnabled && alertPermGranted) {
            guardBadgeView.text = "All-App Assistant: ACTIVE"
            guardBadgeView.setTextColor(Color.parseColor("#16A34A"))
        } else {
            guardBadgeView.text = buildString {
                append("Setup needed: ")
                val missing = mutableListOf<String>()
                if (!alertPermGranted) missing += "Step 1 (Alerts)"
                if (!guardEnabled) missing += "Step 2 (All-App Guard)"
                append(missing.joinToString(" & "))
            }
            guardBadgeView.setTextColor(Color.parseColor("#D97706"))
        }

        appsListView.text = "Active installed apps (${installedApps.size}): $appsSummary"

        val total = LearnedStore.totalLearned(this)
        val senders = LearnedStore.totalSenders(this)
        val keywords = LearnedStore.totalKeywords(this)
        statsView.text = "$total messages analyzed · $senders senders · $keywords patterns learned locally"
    }
}
