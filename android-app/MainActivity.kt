package com.spamshield.ai

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.widget.Button
import android.widget.LinearLayout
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

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        AlertNotifier.ensureChannels(this)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 80, 48, 48)
        }

        val title = TextView(this).apply {
            text = "SpamShield AI"
            textSize = 26f
        }
        statusView = TextView(this).apply {
            textSize = 15f
            setPadding(0, 24, 0, 32)
        }

        val requestBtn = Button(this).apply {
            text = "1. Allow SMS & Alert Permissions"
            setOnClickListener { requestRequiredPermissions() }
        }
        val notifAccessBtn = Button(this).apply {
            text = "2. Enable WhatsApp Notification Guard"
            setOnClickListener {
                startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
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
            }
        }

        root.addView(title)
        root.addView(statusView)
        root.addView(requestBtn)
        root.addView(notifAccessBtn)
        root.addView(testPhishingBtn)
        setContentView(root)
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

    private fun updateStatus() {
        val smsGranted = ContextCompat.checkSelfPermission(
            this,
            Manifest.permission.RECEIVE_SMS
        ) == PackageManager.PERMISSION_GRANTED
        statusView.text = if (smsGranted) {
            "SMS Guard: ACTIVE — Incoming SMS will auto-scan, vibrate, and speak alerts."
        } else {
            "SMS Guard: Needs permission. Tap step 1 below, then enable step 2 for WhatsApp."
        }
    }
}
