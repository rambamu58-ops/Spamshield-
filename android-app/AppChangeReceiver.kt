package com.spamshield.ai

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/**
 * Listens for app uninstall / install events so removed apps (e.g., Telegram)
 * are automatically cleaned from SpamShield's cached active status.
 */
class AppChangeReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action ?: return
        val pkg = intent.data?.schemeSpecificPart ?: return
        if (pkg !in AppRegistry.SUPPORTED_APPS) return

        // Ignore updates (replacing=true) when an app is only updating, not uninstalled
        if (action == Intent.ACTION_PACKAGE_REMOVED) {
            val replacing = intent.getBooleanExtra(Intent.EXTRA_REPLACING, false)
            if (!replacing) {
                LearnedStore.forgetAppTag(context, pkg)
            }
        }
    }
}
