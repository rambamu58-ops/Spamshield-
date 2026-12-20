# SpamShield AI — Native Android App (Truecaller-Style Auto-Alert)

These Kotlin files give you **true automatic background alerts** the exact moment an **SMS** or **WhatsApp** message arrives on your Android phone — classifying **Company / Bank**, **Promotion**, **Spam**, **Scam / Phishing**, and **Safe**, learning senders locally on-device, vibrating, speaking aloud in Hinglish, and showing a popup warning banner before you even tap the message.

## Option A — Cloud APK Build via GitHub Actions (No Android Studio needed)

1. Push/sync this repo to GitHub.
2. Open the **Actions** tab on GitHub → **Build SpamShield AI Android APK**.
3. Wait for the green tick (`✓`), tap the run, and scroll to **Artifacts → `SpamShield-AI-APK`**.
4. Download, unzip, and install `app-debug.apk` on an Android phone (note: Android Advanced Protection blocks sideloaded APKs outside Google Play Store).

## Option B — Build in Android Studio

1. Open **Android Studio** → **New Project** → **Empty Views Activity** (Kotlin, package `com.spamshield.ai`, Min SDK 26).
2. Replace `app/src/main/AndroidManifest.xml` with `AndroidManifest.xml` from this folder.
3. Copy all 6 `.kt` files (`SpamDetector.kt`, `LearnedStore.kt`, `AlertNotifier.kt`, `SmsReceiver.kt`, `WhatsAppNotificationService.kt`, `MainActivity.kt`) into `app/src/main/java/com/spamshield/ai/`.
4. Build the APK (`Build → Build APK`) or a signed `.aab` (`Build → Generate Signed Bundle`) for Google Play Console Internal Testing.
5. Open **SpamShield AI** on your phone:
   - Tap **1. Allow SMS & Alert Permissions** → Allow.
   - Tap **2. Enable WhatsApp Notification Guard** → turn **SpamShield WhatsApp Guard** ON.
   - Test with the **Company / Bank**, **Promotion**, and **Phishing** buttons!
