# SpamShield AI — Play Store Edition

This folder contains the native Android (Kotlin) **SpamShield AI** app prepared for **Google Play Store release**.

## What makes this edition Play Store ready
- **No restricted SMS/Call Log permissions**: Uses `NotificationListenerService` to cover SMS/RCS (Google Messages + OEM SMS apps), WhatsApp, Instagram, Telegram, Messenger, Snapchat, Gmail, Outlook, Yahoo, LinkedIn, X, Discord, and Signal — avoiding Google Play's strict `READ_SMS` / `RECEIVE_SMS` rejections.
- **Target SDK 35 (Android 15)** + `usesCleartextTraffic="false"` (HTTPS-only).
- **Offline-first privacy**: On-device rule engine + adaptive sender/keyword AI brain run 100% locally. Cloud Deep Web Verification is **OFF by default** and requires an explicit opt-in dialog.
- **Prominent Disclosure & Privacy Policy**: Required in-app disclosure modal appears before opening Notification Access settings, and a public Privacy Policy is served at `https://<your-domain>/privacy`.
- **Custom adaptive shield icon** & **R8 shrinking** enabled for release `.aab` bundles.
- **One-tap local data deletion** inside the app.

## Files
- `AndroidManifest.xml` — Play Store–compliant manifest (no `READ_SMS`/`RECEIVE_SMS`)
- `MainActivity.kt` — Material 3 card UI, Prominent Disclosure, Privacy Policy dialog, controls, and test alerts
- `WhatsAppNotificationService.kt` — Multi-app real-time notification listener
- `AppRegistry.kt` / `AppChangeReceiver.kt` — Dynamically tracks installed messaging apps and drops uninstalled ones
- `SpamDetector.kt` — Indian & Hinglish scam/phishing/OTP/promo classifier with trusted-domain allowlist
- `LearnedStore.kt` — On-device adaptive sender + keyword learner
- `LinkInspector.kt` — Opt-in HTTPS redirect unshortener + server verification client (no API key inside APK)
- `AlertNotifier.kt` — High-priority heads-up popups, vibration, and voice assistant alerts
- `SmsReceiver.kt` — Legacy reference only (excluded from the Play Store build by GitHub Actions)

## How to Sign & Publish to Google Play Store
1. **Generate an upload keystore** (once, on your computer):
   ```bash
   keytool -genkey -v -keystore upload-keystore.jks -keyalg RSA -keysize 2048 -validity 10000 -alias upload
   ```
   Back up `upload-keystore.jks` and passwords safely — never commit them to GitHub!
2. **Add 4 GitHub Repository Secrets** (`Settings → Secrets and variables → Actions`):
   - `ANDROID_KEYSTORE_BASE64` — base64 string of `upload-keystore.jks`
   - `ANDROID_KEYSTORE_PASSWORD` — keystore password
   - `ANDROID_KEY_ALIAS` — `upload`
   - `ANDROID_KEY_PASSWORD` — key password
3. **Run GitHub Actions**: Download the signed `SpamShield-AI-PlayStore-AAB` (`app-release.aab`).
4. **Update your production domain** in `LinkInspector.kt` (`DEFAULT_SERVER_URL`) before going live so you control uptime, rate limits, and Privacy Policy hosting (`/privacy`).
5. **Google Play Console ($25 one-time fee)**:
   - Create app (`com.spamshield.ai`), upload `app-release.aab` to **Closed Testing** first (personal developer accounts require **12+ testers opted in for 14 continuous days** before applying for Production).
   - **Privacy Policy URL**: Enter `https://<your-production-domain>/privacy`.
   - **Data Safety Form**: Declare *no data collected automatically by default*, optional encrypted HTTPS transit for user-enabled Cloud Deep Web Verification, and *in-app data deletion supported*.
   - **App Icon & Feature Graphic**: Upload a 512×512 PNG icon and 1024×500 banner matching the emerald shield brand.
   - **Monetization**: Choose **Paid App**, **In-App Subscription (Google Play Billing)**, or **Free + Pro**.

## Selling on Your Own Website
You can place your website landing page pointing users to the **Google Play Store link** (recommended — zero Play Protect warnings and higher buyer trust). Avoid selling raw unsigned APKs directly, since Android Play Protect flags sideloaded notification-reading apps as risky.
