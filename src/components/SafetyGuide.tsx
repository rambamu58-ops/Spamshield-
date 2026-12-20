import { useState } from "react";
import { Check, Copy, Download, PhoneCall, Smartphone } from "lucide-react";
import androidManifest from "../../android-app/AndroidManifest.xml?raw";
import spamDetectorKt from "../../android-app/SpamDetector.kt?raw";
import alertNotifierKt from "../../android-app/AlertNotifier.kt?raw";
import smsReceiverKt from "../../android-app/SmsReceiver.kt?raw";
import whatsappServiceKt from "../../android-app/WhatsAppNotificationService.kt?raw";
import mainActivityKt from "../../android-app/MainActivity.kt?raw";
import androidReadme from "../../android-app/README.md?raw";
import { INDIA_SCAM_GUIDE, OFFICIAL_INDIA_HELPLINES } from "../data/presets";
import { PYTHON_ANALYZER_CODE } from "../data/pythonScript";

const ANDROID_FILES = [
  { name: "README.md", content: androidReadme },
  { name: "AndroidManifest.xml", content: androidManifest },
  { name: "SmsReceiver.kt", content: smsReceiverKt },
  { name: "WhatsAppNotificationService.kt", content: whatsappServiceKt },
  { name: "SpamDetector.kt", content: spamDetectorKt },
  { name: "AlertNotifier.kt", content: alertNotifierKt },
  { name: "MainActivity.kt", content: mainActivityKt },
];

export function SafetyGuide() {
  const [copiedPy, setCopiedPy] = useState(false);
  const [selectedAndroidIdx, setSelectedAndroidIdx] = useState(0);
  const [copiedAndroid, setCopiedAndroid] = useState(false);

  const selectedAndroidFile = ANDROID_FILES[selectedAndroidIdx];

  const handleCopyPython = async () => {
    try {
      await navigator.clipboard.writeText(PYTHON_ANALYZER_CODE);
      setCopiedPy(true);
      setTimeout(() => setCopiedPy(false), 2000);
    } catch {
      setCopiedPy(false);
    }
  };

  const handleDownloadPython = () => {
    const blob = new Blob([PYTHON_ANALYZER_CODE], { type: "text/x-python;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "spamshield_url_analyzer.py";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const handleCopyAndroid = async () => {
    try {
      await navigator.clipboard.writeText(selectedAndroidFile.content);
      setCopiedAndroid(true);
      setTimeout(() => setCopiedAndroid(false), 2000);
    } catch {
      setCopiedAndroid(false);
    }
  };

  const handleDownloadAndroidFile = () => {
    const blob = new Blob([selectedAndroidFile.content], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = selectedAndroidFile.name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-10">
      <div className="max-w-2xl">
        <h1 className="text-3xl sm:text-4xl font-bold tracking-tight text-slate-900 dark:text-white">
          India safety guide & reporting
        </h1>
        <p className="mt-2.5 text-sm sm:text-base text-slate-600 dark:text-slate-400 leading-relaxed">
          Quick reference for the most common SMS, WhatsApp, and phone scams targeting smartphone users in India — plus official places to report fraud fast.
        </p>
      </div>

      {/* Official Helplines */}
      <section aria-labelledby="helplines-heading">
        <h2 id="helplines-heading" className="text-lg font-semibold text-slate-900 dark:text-slate-100 mb-4">
          Official Indian reporting channels
        </h2>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          {OFFICIAL_INDIA_HELPLINES.map((item) => (
            <div
              key={item.value}
              className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl p-5 flex flex-col justify-between gap-3"
            >
              <div>
                <div className="flex items-center gap-2 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <PhoneCall className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                  <span>{item.label}</span>
                </div>
                <div className="mt-2 font-mono text-lg font-bold text-slate-900 dark:text-white break-words">
                  {item.value}
                </div>
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                {item.detail}
              </p>
            </div>
          ))}
        </div>
      </section>

      {/* Common Indian Scams */}
      <section aria-labelledby="scam-patterns-heading">
        <h2 id="scam-patterns-heading" className="text-lg font-semibold text-slate-900 dark:text-slate-100 mb-4">
          Common scams to recognize
        </h2>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {INDIA_SCAM_GUIDE.map((scam) => (
            <article
              key={scam.title}
              className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl p-5 sm:p-6 space-y-3"
            >
              <div>
                <div className="text-xs text-slate-500 dark:text-slate-400">{scam.channel}</div>
                <h3 className="mt-1 text-base font-semibold text-slate-900 dark:text-slate-100">
                  {scam.title}
                </h3>
              </div>
              <p className="text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
                {scam.howItWorks}
              </p>
              <div className="pt-3 border-t border-slate-100 dark:border-slate-800 space-y-1.5 text-xs sm:text-sm">
                <p className="text-red-700 dark:text-red-400">
                  <span className="font-semibold">Red flag:</span> {scam.redFlag}
                </p>
                <p className="text-emerald-700 dark:text-emerald-400">
                  <span className="font-semibold">What to do:</span> {scam.action}
                </p>
              </div>
            </article>
          ))}
        </div>
      </section>

      {/* Project Overview (Portfolio / Academic Summary) */}
      <section
        aria-labelledby="project-overview-heading"
        className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl p-5 sm:p-6 space-y-4"
      >
        <div>
          <h2
            id="project-overview-heading"
            className="text-base sm:text-lg font-semibold text-slate-900 dark:text-slate-100"
          >
            About this project — SpamShield AI
          </h2>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400 leading-relaxed max-w-3xl">
            Designed as a daily-use phishing and spam defense tool tailored for smartphone users in India, combining fast rule-based URL inspection, AI message context analysis, Hinglish/English explanations, local sender blocking, and tactile/voice warning alerts.
          </p>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 pt-2 border-t border-slate-100 dark:border-slate-800 text-xs sm:text-sm">
          <div>
            <div className="font-semibold text-slate-900 dark:text-slate-100">Core engine</div>
            <p className="mt-1 text-slate-600 dark:text-slate-400">
              URL extractor, IP & shortener check, Indian bank brand-spoof detector (TypeScript + Python 3).
            </p>
          </div>
          <div>
            <div className="font-semibold text-slate-900 dark:text-slate-100">AI analysis</div>
            <p className="mt-1 text-slate-600 dark:text-slate-400">
              Server-side Gemini classification returning red flags, Hinglish summary, and action advice.
            </p>
          </div>
          <div>
            <div className="font-semibold text-slate-900 dark:text-slate-100">Instant alerts</div>
            <p className="mt-1 text-slate-600 dark:text-slate-400">
              Vibration patterns, Web Audio chimes, speech synthesis warnings, and popup notifications.
            </p>
          </div>
          <div>
            <div className="font-semibold text-slate-900 dark:text-slate-100">Privacy model</div>
            <p className="mt-1 text-slate-600 dark:text-slate-400">
              Scan history, alert preferences, and blocked senders stay strictly inside local device storage.
            </p>
          </div>
        </div>
      </section>

      {/* Native Android Truecaller-Style App (Kotlin) */}
      <section
        aria-labelledby="android-module-heading"
        className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl overflow-hidden"
      >
        <div className="p-5 sm:p-6 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
          <div>
            <h2
              id="android-module-heading"
              className="inline-flex items-center gap-2 text-base sm:text-lg font-semibold text-slate-900 dark:text-slate-100"
            >
              <Smartphone className="w-5 h-5 text-slate-500 dark:text-slate-400" aria-hidden="true" />
              Truecaller-Style Android App (Kotlin)
            </h2>
            <p className="mt-1 text-xs sm:text-sm text-slate-600 dark:text-slate-400">
              Complete native Android starter files (<span className="font-mono">android-app/</span>) using <span className="font-mono">SmsReceiver</span> and <span className="font-mono">NotificationListenerService</span> to auto-detect incoming SMS & WhatsApp messages with vibration, voice alerts, and popup banners. Build the APK in Android Studio.
            </p>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={handleCopyAndroid}
              className="inline-flex items-center gap-1.5 min-h-[40px] px-3.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-slate-100 hover:bg-slate-200 dark:bg-slate-800 dark:hover:bg-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              {copiedAndroid ? (
                <>
                  <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
                  Copied
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                  Copy file
                </>
              )}
            </button>
            <button
              type="button"
              onClick={handleDownloadAndroidFile}
              className="inline-flex items-center gap-1.5 min-h-[40px] px-3.5 text-xs font-semibold text-white bg-slate-900 hover:bg-slate-800 dark:bg-slate-100 dark:text-slate-950 dark:hover:bg-white rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              Download {selectedAndroidFile.name}
            </button>
          </div>
        </div>

        <div className="px-4 sm:px-5 py-3 bg-slate-50 dark:bg-slate-950/60 border-b border-slate-200 dark:border-slate-800 flex flex-wrap gap-1.5">
          {ANDROID_FILES.map((file, idx) => (
            <button
              key={file.name}
              type="button"
              onClick={() => {
                setSelectedAndroidIdx(idx);
                setCopiedAndroid(false);
              }}
              className={`min-h-[34px] px-3 text-xs font-mono rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                idx === selectedAndroidIdx
                  ? "bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-950 font-semibold"
                  : "text-slate-600 hover:text-slate-900 hover:bg-slate-200/70 dark:text-slate-400 dark:hover:text-slate-100 dark:hover:bg-slate-800"
              }`}
            >
              {file.name}
            </button>
          ))}
        </div>

        <div className="bg-slate-950 text-slate-200 p-4 sm:p-5 overflow-x-auto max-h-[400px]">
          <pre className="font-mono text-xs leading-relaxed">
            <code>{selectedAndroidFile.content}</code>
          </pre>
        </div>
      </section>

      {/* Python URL Analyzer Module */}
      <section
        aria-labelledby="python-module-heading"
        className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl overflow-hidden"
      >
        <div className="p-5 sm:p-6 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
          <div>
            <h2
              id="python-module-heading"
              className="text-base sm:text-lg font-semibold text-slate-900 dark:text-slate-100"
            >
              Standalone Python URL Analyzer
            </h2>
            <p className="mt-1 text-xs sm:text-sm text-slate-600 dark:text-slate-400">
              Zero-dependency Python 3 module (<span className="font-mono">spamshield_url_analyzer.py</span>) implementing URL extraction, IP/domain/shortener detection, 0–100 risk scoring, and green/orange/red safety indicators.
            </p>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={handleCopyPython}
              className="inline-flex items-center gap-1.5 min-h-[40px] px-3.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-slate-100 hover:bg-slate-200 dark:bg-slate-800 dark:hover:bg-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              {copiedPy ? (
                <>
                  <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
                  Copied
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                  Copy Python
                </>
              )}
            </button>
            <button
              type="button"
              onClick={handleDownloadPython}
              className="inline-flex items-center gap-1.5 min-h-[40px] px-3.5 text-xs font-semibold text-white bg-slate-900 hover:bg-slate-800 dark:bg-slate-100 dark:text-slate-950 dark:hover:bg-white rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              Download .py
            </button>
          </div>
        </div>
        <div className="bg-slate-950 text-slate-200 p-4 sm:p-5 overflow-x-auto max-h-[400px]">
          <pre className="font-mono text-xs leading-relaxed">
            <code>{PYTHON_ANALYZER_CODE}</code>
          </pre>
        </div>
      </section>
    </div>
  );
}
