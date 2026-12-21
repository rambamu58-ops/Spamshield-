package com.spamshield.ai

import android.content.Context
import android.content.pm.PackageManager

/**
 * Single source of truth for supported messaging & social apps.
 * Dynamically checks PackageManager so uninstalled apps (e.g., if you delete Telegram)
 * are automatically excluded from active monitoring and the status screen.
 */
object AppRegistry {

    val SUPPORTED_APPS: Map<String, String> = linkedMapOf(
        "com.whatsapp" to "WhatsApp",
        "com.whatsapp.w4b" to "WhatsApp Business",
        "com.google.android.apps.messaging" to "SMS (Google Messages)",
        "com.samsung.android.messaging" to "SMS (Samsung)",
        "com.android.mms" to "SMS",
        "com.coloros.mms" to "SMS (Oppo/Realme)",
        "com.oplus.mms" to "SMS (OnePlus/Oppo)",
        "com.oneplus.mms" to "SMS (OnePlus)",
        "com.xiaomi.mms" to "SMS (Xiaomi)",
        "com.miui.mms" to "SMS (MIUI)",
        "com.vivo.mms" to "SMS (Vivo)",
        "com.iqoo.mms" to "SMS (iQOO)",
        "com.instagram.android" to "Instagram",
        "com.instagram.lite" to "Instagram Lite",
        "org.telegram.messenger" to "Telegram",
        "org.telegram.messenger.web" to "Telegram",
        "com.facebook.orca" to "Messenger",
        "com.facebook.mlite" to "Messenger Lite",
        "com.snapchat.android" to "Snapchat",
        "com.google.android.gm" to "Gmail",
        "com.microsoft.office.outlook" to "Outlook",
        "com.yahoo.mobile.client.android.mail" to "Yahoo Mail",
        "com.linkedin.android" to "LinkedIn",
        "com.twitter.android" to "X",
        "com.discord" to "Discord",
        "org.thoughtcrime.securesms" to "Signal"
    )

    fun getChannelLabel(pkg: String): String? {
        val raw = SUPPORTED_APPS[pkg] ?: return null
        return when {
            raw.startsWith("SMS") -> "SMS"
            raw.startsWith("WhatsApp") -> "WhatsApp"
            raw.startsWith("Instagram") -> "Instagram"
            raw.startsWith("Messenger") -> "Messenger"
            raw in setOf("Gmail", "Outlook", "Yahoo Mail") -> "Email"
            else -> raw
        }
    }

    fun isInstalled(context: Context, pkg: String): Boolean {
        return try {
            context.packageManager.getPackageInfo(pkg, 0)
            true
        } catch (_: PackageManager.NameNotFoundException) {
            false
        } catch (_: Exception) {
            false
        }
    }

    /**
     * Returns unique human-readable names of currently installed messaging apps on this phone.
     * Uninstalled apps automatically vanish from this list.
     */
    fun getInstalledAppNames(context: Context): List<String> {
        val result = linkedSetOf<String>()
        for ((pkg, label) in SUPPORTED_APPS) {
            if (isInstalled(context, pkg)) {
                val shortName = when {
                    label.startsWith("SMS") -> "SMS"
                    label.startsWith("WhatsApp") -> "WhatsApp"
                    label.startsWith("Instagram") -> "Instagram"
                    label.startsWith("Messenger") -> "Messenger"
                    else -> label
                }
                result += shortName
            }
        }
        return result.toList()
    }
}
