import { useState } from "react";
import { Bell, BellRing, Smartphone, Volume2, Vibrate } from "lucide-react";
import { MESSAGE_PRESETS } from "../data/presets";
import {
  canVibrate,
  getNotificationPermission,
  getSpokenMessage,
  instantHeuristicScan,
  requestNotificationPermission,
} from "../lib/alerts";
import { getVerdictStyles } from "../lib/analyzer";
import type { AlertSettings, IncomingAlert, SamplePreset, Verdict } from "../types";

interface LiveGuardProps {
  settings: AlertSettings;
  onUpdateSettings: (next: AlertSettings) => void;
  onTriggerAlert: (alert: IncomingAlert) => void;
}

export function LiveGuard({ settings, onUpdateSettings, onTriggerAlert }: LiveGuardProps) {
  const [notifPermission, setNotifPermission] = useState<NotificationPermission | "unsupported">(
    () => getNotificationPermission()
  );
  const vibrationSupported = canVibrate();

  const toggle = (key: keyof Omit<AlertSettings, "language">) => {
    onUpdateSettings({ ...settings, [key]: !settings[key] });
  };

  const handleEnableNotifications = async () => {
    const result = await requestNotificationPermission();
    setNotifPermission(result);
    if (result === "granted") {
      onUpdateSettings({ ...settings, notifications: true });
    }
  };

  const fireTestAlert = (verdict: Verdict) => {
    const score = verdict === "phishing" ? 95 : verdict === "spam" ? 45 : 5;
    const title =
      verdict === "phishing"
        ? "Phishing Risk Detected"
        : verdict === "spam"
        ? "Likely Spam Message"
        : "Looks Safe";
    const sampleMsg =
      verdict === "phishing"
        ? "Dear customer, your SBI YONO KYC expires today. Update at http://sbi-kyc-update.xyz/verify"
        : verdict === "spam"
        ? "Part-time job: earn Rs 5,000/day liking videos. Join https://tinyurl.com/daily-task-india"
        : "482910 is your OTP for Rs 1,250 at SWIGGY. Do NOT share this OTP. Official: https://www.hdfcbank.com";

    onTriggerAlert({
      id: `test_${Date.now()}`,
      verdict,
      riskScore: score,
      title,
      message: sampleMsg,
      channel: verdict === "spam" ? "WhatsApp" : "SMS",
      reasons:
        verdict === "phishing"
          ? ["Spoofed SBI domain on .xyz with urgent KYC blocking threat."]
          : verdict === "spam"
          ? ["Suspicious job offer with a shortened URL hiding the destination."]
          : ["Legitimate OTP safety reminder pointing only to official hdfcbank.com."],
      spokenText: getSpokenMessage(verdict, score, settings.language),
    });
  };

  const handleSimulateIncoming = (preset: SamplePreset) => {
    const alert = instantHeuristicScan(
      preset.message,
      preset.channel,
      preset.sender,
      settings.language
    );
    onTriggerAlert(alert);
  };

  return (
    <div className="space-y-8">
      <div className="max-w-2xl">
        <h1 className="text-3xl sm:text-4xl font-bold tracking-tight text-slate-900 dark:text-white">
          Instant alerts & live guard
        </h1>
        <p className="mt-2.5 text-sm sm:text-base text-slate-600 dark:text-slate-400 leading-relaxed">
          Get warned immediately with vibration, voice alert, chime sound, and notification banner the moment a suspicious message is pasted or checked.
        </p>
      </div>

      {/* Browser boundary honesty note */}
      <div className="p-4 sm:p-5 rounded-2xl bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 flex items-start gap-3">
        <Smartphone className="w-5 h-5 text-slate-600 dark:text-slate-400 shrink-0 mt-0.5" aria-hidden="true" />
        <p className="text-xs sm:text-sm text-slate-700 dark:text-slate-300 leading-relaxed">
          <span className="font-semibold text-slate-900 dark:text-slate-100">How this works on a web app:</span>{" "}
          Browsers cannot silently read incoming SMS or WhatsApp messages in the background (Android/iOS only allow that for native apps with system SMS/notification permissions). Here, SpamShield AI triggers instant vibration, voice, sound, and banner alerts automatically as soon as you paste a message, scan a link, or test an incoming message below.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 lg:gap-8 items-start">
        {/* Alert Toggles */}
        <section className="lg:col-span-6 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl overflow-hidden">
          <div className="p-5 sm:p-6 border-b border-slate-200 dark:border-slate-800">
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Alert preferences
            </h2>
            <p className="mt-1 text-xs sm:text-sm text-slate-500 dark:text-slate-400">
              Choose how SpamShield AI warns you for safe, spam, and phishing messages.
            </p>
          </div>

          <div className="divide-y divide-slate-200 dark:divide-slate-800">
            {/* Language */}
            <div className="px-5 sm:px-6 py-4 flex items-center justify-between gap-4">
              <div>
                <div className="text-sm font-medium text-slate-900 dark:text-slate-100">
                  Voice language
                </div>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Speak alerts aloud in simple Hinglish or English.
                </p>
              </div>
              <div className="inline-flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg shrink-0">
                <button
                  type="button"
                  onClick={() => onUpdateSettings({ ...settings, language: "hi" })}
                  className={`min-h-[32px] px-3 text-xs font-medium rounded-md transition-colors cursor-pointer ${
                    settings.language === "hi"
                      ? "bg-white text-slate-900 shadow-xs dark:bg-slate-950 dark:text-white"
                      : "text-slate-600 dark:text-slate-400"
                  }`}
                >
                  Hinglish
                </button>
                <button
                  type="button"
                  onClick={() => onUpdateSettings({ ...settings, language: "en" })}
                  className={`min-h-[32px] px-3 text-xs font-medium rounded-md transition-colors cursor-pointer ${
                    settings.language === "en"
                      ? "bg-white text-slate-900 shadow-xs dark:bg-slate-950 dark:text-white"
                      : "text-slate-600 dark:text-slate-400"
                  }`}
                >
                  English
                </button>
              </div>
            </div>

            {/* Vibrate */}
            <div className="px-5 sm:px-6 py-4 flex items-center justify-between gap-4">
              <div className="flex items-start gap-3">
                <Vibrate className="w-5 h-5 text-slate-500 dark:text-slate-400 shrink-0 mt-0.5" aria-hidden="true" />
                <div>
                  <div className="text-sm font-medium text-slate-900 dark:text-slate-100">
                    Vibration pattern
                  </div>
                  <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                    1 buzz = Safe · 2 buzzes = Spam · 3 long buzzes = Phishing.
                    {!vibrationSupported ? " (Best supported on Android phones.)" : ""}
                  </p>
                </div>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={settings.vibrate}
                onClick={() => toggle("vibrate")}
                className={`relative w-11 h-6 rounded-full transition-colors shrink-0 cursor-pointer ${
                  settings.vibrate ? "bg-slate-900 dark:bg-emerald-500" : "bg-slate-300 dark:bg-slate-700"
                }`}
              >
                <span
                  className={`block w-4.5 h-4.5 rounded-full bg-white shadow-xs transition-transform ${
                    settings.vibrate ? "translate-x-5.5" : "translate-x-0.5"
                  }`}
                />
              </button>
            </div>

            {/* Voice */}
            <div className="px-5 sm:px-6 py-4 flex items-center justify-between gap-4">
              <div className="flex items-start gap-3">
                <Volume2 className="w-5 h-5 text-slate-500 dark:text-slate-400 shrink-0 mt-0.5" aria-hidden="true" />
                <div>
                  <div className="text-sm font-medium text-slate-900 dark:text-slate-100">
                    Voice alert (read aloud)
                  </div>
                  <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                    Speaks immediately whether a message is safe, spam, or phishing.
                  </p>
                </div>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={settings.voice}
                onClick={() => toggle("voice")}
                className={`relative w-11 h-6 rounded-full transition-colors shrink-0 cursor-pointer ${
                  settings.voice ? "bg-slate-900 dark:bg-emerald-500" : "bg-slate-300 dark:bg-slate-700"
                }`}
              >
                <span
                  className={`block w-4.5 h-4.5 rounded-full bg-white shadow-xs transition-transform ${
                    settings.voice ? "translate-x-5.5" : "translate-x-0.5"
                  }`}
                />
              </button>
            </div>

            {/* Sound */}
            <div className="px-5 sm:px-6 py-4 flex items-center justify-between gap-4">
              <div className="flex items-start gap-3">
                <Bell className="w-5 h-5 text-slate-500 dark:text-slate-400 shrink-0 mt-0.5" aria-hidden="true" />
                <div>
                  <div className="text-sm font-medium text-slate-900 dark:text-slate-100">
                    Alert chime sound
                  </div>
                  <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                    Distinct tone for safe, spam, and urgent phishing threats.
                  </p>
                </div>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={settings.sound}
                onClick={() => toggle("sound")}
                className={`relative w-11 h-6 rounded-full transition-colors shrink-0 cursor-pointer ${
                  settings.sound ? "bg-slate-900 dark:bg-emerald-500" : "bg-slate-300 dark:bg-slate-700"
                }`}
              >
                <span
                  className={`block w-4.5 h-4.5 rounded-full bg-white shadow-xs transition-transform ${
                    settings.sound ? "translate-x-5.5" : "translate-x-0.5"
                  }`}
                />
              </button>
            </div>

            {/* Auto-scan on paste */}
            <div className="px-5 sm:px-6 py-4 flex items-center justify-between gap-4">
              <div className="flex items-start gap-3">
                <BellRing className="w-5 h-5 text-slate-500 dark:text-slate-400 shrink-0 mt-0.5" aria-hidden="true" />
                <div>
                  <div className="text-sm font-medium text-slate-900 dark:text-slate-100">
                    Auto-alert on paste
                  </div>
                  <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                    Instantly warn before you even press Scan in the message box.
                  </p>
                </div>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={settings.autoScanOnPaste}
                onClick={() => toggle("autoScanOnPaste")}
                className={`relative w-11 h-6 rounded-full transition-colors shrink-0 cursor-pointer ${
                  settings.autoScanOnPaste ? "bg-slate-900 dark:bg-emerald-500" : "bg-slate-300 dark:bg-slate-700"
                }`}
              >
                <span
                  className={`block w-4.5 h-4.5 rounded-full bg-white shadow-xs transition-transform ${
                    settings.autoScanOnPaste ? "translate-x-5.5" : "translate-x-0.5"
                  }`}
                />
              </button>
            </div>

            {/* Browser Notifications */}
            <div className="px-5 sm:px-6 py-4 flex flex-wrap items-center justify-between gap-3">
              <div>
                <div className="text-sm font-medium text-slate-900 dark:text-slate-100">
                  Popup notifications
                </div>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  {notifPermission === "granted"
                    ? "Enabled on this browser."
                    : notifPermission === "denied"
                    ? "Blocked in browser settings. In-app banner alerts still work."
                    : notifPermission === "unsupported"
                    ? "Not supported here. In-app banner alerts still work."
                    : "Allow notifications to get OS-level warning banners."}
                </p>
              </div>
              {notifPermission === "granted" ? (
                <button
                  type="button"
                  role="switch"
                  aria-checked={settings.notifications}
                  onClick={() => toggle("notifications")}
                  className={`relative w-11 h-6 rounded-full transition-colors shrink-0 cursor-pointer ${
                    settings.notifications ? "bg-slate-900 dark:bg-emerald-500" : "bg-slate-300 dark:bg-slate-700"
                  }`}
                >
                  <span
                    className={`block w-4.5 h-4.5 rounded-full bg-white shadow-xs transition-transform ${
                      settings.notifications ? "translate-x-5.5" : "translate-x-0.5"
                    }`}
                  />
                </button>
              ) : notifPermission !== "unsupported" && notifPermission !== "denied" ? (
                <button
                  type="button"
                  onClick={handleEnableNotifications}
                  className="min-h-[38px] px-3.5 text-xs font-semibold text-white bg-slate-900 hover:bg-slate-800 dark:bg-slate-100 dark:text-slate-950 dark:hover:bg-white rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  Enable alerts
                </button>
              ) : null}
            </div>
          </div>
        </section>

        {/* Test & Simulate Incoming Messages */}
        <section className="lg:col-span-6 space-y-6">
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl p-5 sm:p-6 space-y-4">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Test alert feel now
              </h2>
              <p className="mt-1 text-xs sm:text-sm text-slate-500 dark:text-slate-400">
                Tap a button to feel the vibration, hear the voice warning, and see the alert popup.
              </p>
            </div>
            <div className="grid grid-cols-3 gap-2.5">
              {(["safe", "spam", "phishing"] as const).map((tier) => {
                const s = getVerdictStyles(tier);
                return (
                  <button
                    key={tier}
                    type="button"
                    onClick={() => fireTestAlert(tier)}
                    className={`min-h-[48px] px-3 text-xs sm:text-sm font-semibold rounded-xl border transition-opacity hover:opacity-85 cursor-pointer ${s.borderClass} ${s.subtleBg} ${s.textClass}`}
                  >
                    Test {s.shortLabel}
                  </button>
                );
              })}
            </div>
          </div>

          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl overflow-hidden">
            <div className="p-5 sm:p-6 border-b border-slate-200 dark:border-slate-800">
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Simulate an incoming message
              </h2>
              <p className="mt-1 text-xs sm:text-sm text-slate-500 dark:text-slate-400">
                Tap any realistic Indian message below to preview instant pre-alert detection before you open it.
              </p>
            </div>
            <div className="divide-y divide-slate-200 dark:divide-slate-800">
              {MESSAGE_PRESETS.slice(0, 4).map((preset) => (
                <button
                  key={preset.id}
                  type="button"
                  onClick={() => handleSimulateIncoming(preset)}
                  className="w-full px-5 sm:px-6 py-3.5 text-left hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors flex items-center justify-between gap-4 cursor-pointer"
                >
                  <div className="min-w-0">
                    <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      {preset.label}
                    </div>
                    <p className="text-xs text-slate-500 dark:text-slate-400 truncate mt-0.5">
                      {preset.channel} · {preset.sender} · {preset.message}
                    </p>
                  </div>
                  <span className="text-xs font-medium text-slate-700 dark:text-slate-300 whitespace-nowrap shrink-0">
                    Simulate
                  </span>
                </button>
              ))}
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}
