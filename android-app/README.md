# SpamShield AI — Native Android App (Truecaller-Style Auto-Alert)

These Kotlin files give you **true automatic background alerts** the exact moment an **SMS** or **WhatsApp** message arrives on your Android phone — vibrating, speaking aloud in Hinglish, and showing a popup warning banner before you even tap the message.

## Setup in Android Studio (5 minutes)

1. Open **Android Studio** → **New Project** → **Empty Views Activity**.
   - Language: **Kotlin**
   - Package name: `com.spamshield.ai`
   - Minimum SDK: **API 26 (Android 8.0)**
2. Replace `app/src/main/AndroidManifest.xml` with `AndroidManifest.xml` from this folder.
3. Copy these 5 Kotlin files into `app/src/main/java/com/spamshield/ai/`:
   - `SpamDetector.kt`
   - `AlertNotifier.kt`
   - `SmsReceiver.kt`
   - `WhatsAppNotificationService.kt`
   - `MainActivity.kt`
4. Ensure `androidx.core:core-ktx` and `com.google.android.material:material` are in `app/build.gradle.kts` (included by default).
5. Connect your Android phone (or click **Build → Build APK**) and install the APK.
6. Open **SpamShield AI** on your phone:
   - Tap **1. Allow SMS & Alert Permissions** → Allow.
   - Tap **2. Enable WhatsApp Notification Guard** → turn **SpamShield WhatsApp Guard** ON.
   - Tap **Test Phishing Vibration + Voice Alert** to verify it works!
